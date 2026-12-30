use std::collections::BTreeMap;

use caushell_profile::{
    ArgumentFieldCount, ResolveInvocationArtifactResult, ResolvedInvocationArtifact,
    ValueMaterialization, argument_structure,
};
use caushell_runner::ExecutionUnitResolveRecord;
use caushell_types::{
    ExecutionSemanticsFact, ImplicitInputSource, NativeArgvEffectEnvelope, PathResolution,
    PathTargetFact, PathTargetOperation, RuntimeInputSource, SemanticGapKind, SemanticResolution,
    UnresolvedArgument,
};

pub(crate) fn semantic_reasons(
    records: &[ExecutionUnitResolveRecord],
    operations: &mut [ExecutionSemanticsFact],
    targets: &[PathTargetFact],
) -> BTreeMap<String, Vec<String>> {
    let mut reasons = BTreeMap::<String, Vec<String>>::new();
    let mut add = |node: &str, reason: String| {
        let unit = reasons.entry(node.to_owned()).or_default();
        if !unit.contains(&reason) {
            unit.push(reason);
        }
    };

    let mut inputs = BTreeMap::new();
    for record in records {
        if let ResolveInvocationArtifactResult::Resolved(r) = &record.result
            && (r.bound.native_argv_effect_envelope.is_some()
                || !r.bound.unresolved_argument_spans.is_empty())
        {
            inputs.insert(record.source_node_id.0.as_str(), r);
        }
    }
    for op in operations {
        let node = op.source.node_id.as_str();
        let Some(resolved) = inputs.get(node) else {
            continue;
        };
        if let Some(effects) = resolved.bound.native_argv_effect_envelope {
            add(node, argument_effects(effects));
        }
        if op.operation_semantics_unresolved {
            explain_arguments(resolved, &mut op.unresolved_arguments, |reason| {
                add(node, reason)
            });
        }
    }
    for target in targets {
        if let Some(reason) = path_reason(target) {
            add(&target.source_node_id, reason);
        }
    }
    reasons
}

fn argument_effects(effects: NativeArgvEffectEnvelope) -> String {
    let mut kinds = Vec::new();
    if effects.reads_content() {
        kinds.push("content reads");
    }
    if effects.queries_metadata() {
        kinds.push("metadata queries");
    }
    if effects.queries_network() {
        kinds.push("network queries");
    }
    let extra = if kinds.is_empty() {
        String::new()
    } else {
        format!(" and {}", kinds.join(", "))
    };
    format!("The command arguments limit the tool to data processing{extra}.")
}

fn explain_arguments(
    resolved: &ResolvedInvocationArtifact,
    words: &mut [UnresolvedArgument],
    mut add: impl FnMut(String),
) {
    // Match by source span because expansion can shift argument positions.
    let mut positions = BTreeMap::new();
    for word in words {
        if let Some(arg) = resolved.projection.args.get(word.position - 1) {
            positions.insert((arg.span.start_byte, arg.span.end_byte), word);
        }
    }
    let materialized = &resolved.materialized_projection;
    let args = &materialized.invocation.args;
    for (i, (arg, value)) in args.iter().zip(&materialized.arg_resolutions).enumerate() {
        let span = (arg.span.start_byte, arg.span.end_byte);
        let Some(&control) = resolved.bound.unresolved_argument_spans.get(&span) else {
            continue;
        };
        if let Some(source) = arg.implicit_input_source {
            add(format!(
                "The role of arguments supplied by {} is unresolved.",
                input_name(source)
            ));
            continue;
        }
        let Some(word) = positions.remove(&span) else {
            continue;
        };
        let position = word.position;
        if args.get(i + 1).is_some_and(|next| next.span == arg.span) {
            add(format!(
                "Argument {position} expands into multiple fields with unresolved roles."
            ));
            continue;
        }
        let structure = argument_structure(arg);
        word.field_count = Some(structure.fields);
        word.value_known = Some(structure.exact);
        word.may_be_control_argument = control;
        let fields = match structure.fields {
            ArgumentFieldCount::ExactlyOne => "forms one field",
            ArgumentFieldCount::ZeroOrMore => "can expand to zero or more fields",
            ArgumentFieldCount::Unknown => "has an unknown number of fields after expansion",
        };
        let origin = match value {
            ValueMaterialization::MissingBinding { .. } => {
                "depends on an unavailable variable value and "
            }
            ValueMaterialization::UnsupportedDynamicBinding { .. } => {
                "depends on a dynamic binding and "
            }
            ValueMaterialization::RequiresRuntimeInput { source, .. } => match source {
                RuntimeInputSource::StdinData | RuntimeInputSource::StdinPayload => {
                    "depends on standard input and "
                }
                RuntimeInputSource::InteractiveSession => "depends on interactive input and ",
            },
            _ => "",
        };
        add(format!(
            "Argument {position} {origin}{fields}. Its role in the operation is unresolved."
        ));
    }
}

fn input_name(source: ImplicitInputSource) -> &'static str {
    match source {
        ImplicitInputSource::StdinData | ImplicitInputSource::StdinPayload => "standard input",
        ImplicitInputSource::InteractiveSession => "interactive input",
        ImplicitInputSource::DispatchOutput => "dispatch output",
        ImplicitInputSource::CommandSubstitution => "command substitution",
        ImplicitInputSource::InheritedEnvironment => "the inherited environment",
        ImplicitInputSource::ToolConfiguration => "tool configuration",
        ImplicitInputSource::ShellIteration => "a loop iteration",
    }
}

fn path_reason(target: &PathTargetFact) -> Option<String> {
    let SemanticResolution::Unresolved { gap } = &target.resolution else {
        return None;
    };
    let operation = match target.operation {
        PathTargetOperation::Write => "write target",
        PathTargetOperation::Delete => "deletion target",
        PathTargetOperation::MoveSource => "move source",
        PathTargetOperation::Metadata => "metadata change target",
        PathTargetOperation::ExecuteFile => "execution target",
        PathTargetOperation::LoadCode => "code load path",
        PathTargetOperation::StartupConfig => "startup configuration path",
        PathTargetOperation::WorkingDirectory | PathTargetOperation::WorkspaceRoot => return None,
    };
    if let Some(source) = target.input_source {
        return Some(format!(
            "The {operation} depends on {} and is unresolved.",
            input_name(source)
        ));
    }
    let cause = match &target.lexical {
        PathResolution::MissingBinding { .. } => "a variable value is unavailable",
        PathResolution::UnsupportedDynamicBinding { .. } => "the variable binding is dynamic",
        PathResolution::UnsupportedDynamicText { .. } => "the path depends on a dynamic expression",
        PathResolution::HomeUnavailable { .. } => "the home directory is unknown",
        _ => match gap.kind {
            SemanticGapKind::NamespaceMutation => "a prior operation may change the path",
            SemanticGapKind::FilesystemUnavailable => "filesystem information is unavailable",
            SemanticGapKind::LinkCycle => "path resolution encountered a link cycle",
            SemanticGapKind::UnresolvedOperation => "the operation is only partially understood",
            SemanticGapKind::BudgetExceeded | SemanticGapKind::UnknownTarget => return None,
        },
    };
    Some(format!("The {operation} is unresolved because {cause}."))
}

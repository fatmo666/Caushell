//! Field and cardinality guarantees over newline-delimited stdout. Unknown
//! input bytes may influence record selection without influencing a field.
use crate::{
    ArgumentBindingSource, BoundValue, CommandProfile, EnvironmentValueRef, OptionScopePolicy,
    ResolvedInvocationArtifact, SemanticValueResolution, SessionBindings, ValueProjection,
    argument_structure, bind_invocation, project_value, select_invocation,
};

// Restrict the named stdin record to the untranslated default. The planner
// requests these same facts from the owning Bash environment.
pub(crate) const GREP_STDIN_LABEL_ENVIRONMENT: &[(&str, &[&str])] = &[
    ("GREP_OPTIONS", &[""]),
    ("LANGUAGE", &[""]),
    ("NLSPATH", &[""]),
    ("LOCPATH", &[""]),
    ("LC_ALL", &["", "C", "POSIX"]),
    ("LC_MESSAGES", &["", "C", "POSIX"]),
    ("LANG", &["", "C", "POSIX"]),
];

fn grep_default_stdin_label(bindings: &SessionBindings) -> Option<&'static str> {
    GREP_STDIN_LABEL_ENVIRONMENT
        .iter()
        .all(|(name, permitted)| match bindings.environment_value(name) {
            EnvironmentValueRef::Absent => true,
            EnvironmentValueRef::Present(crate::SessionValue::ExactScalar(value)) => {
                permitted.contains(&value.as_str())
            }
            _ => false,
        })
        .then_some("(standard input)")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TextRecordFields {
    DelimitedDecimalPrefix { delimiter: u8 },
    Decimal,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TextRecordStream {
    pub fields: TextRecordFields,
    pub max_records: Option<u64>,
}

impl ResolvedInvocationArtifact {
    /// The caller proves command identity and exclusive pipe ownership. This
    /// uses owned flags and the selected Profile, never a command-text match.
    pub fn proven_stdout_text_records(
        &self,
        input: Option<TextRecordStream>,
        bindings: &SessionBindings,
    ) -> Option<TextRecordStream> {
        self.proven_stream_contract()?;
        if let Some(limit) = self.proven_stdout_line_prefix_length() {
            let mut records = input?;
            records.max_records = Some(records.max_records.map_or(limit, |old| old.min(limit)));
            return Some(records);
        }
        match self.normalized_command_name.as_str() {
            "grep" if input.is_none() => self.grep_line_records(bindings),
            "cut" => self.cut_first_field(input?),
            _ => None,
        }
    }

    /// Zero records or one default filename. The caller owns executable
    /// lookup and the stdout route. Input contents only decide whether grep
    /// finds a match, without supplying the filename written to stdout.
    pub fn proven_grep_stdin_filename(
        &self,
        profile: &CommandProfile,
        bindings: &SessionBindings,
    ) -> Option<&'static str> {
        if profile.primary_name() != "grep" || self.normalized_command_name != "grep" {
            return None;
        }
        self.proven_stream_contract()?;
        let label = grep_default_stdin_label(bindings)?;
        let argv = &self.materialized_projection.invocation;
        if !argv.args.iter().all(|arg| argument_structure(arg).exact_value().is_some()) {
            return None;
        }
        // Require a leading option region so the proof also holds when the
        // native parser stops at its first operand. Audit with the normal
        // binder: an option-like pattern (e.g. a value of -e) is not a flag.
        let mut audited = profile.clone();
        audited.option_scope = OptionScopePolicy::LeadingOptions;
        audited.opaque_on_unresolved = true;
        audited.read_only_control_surface = false;
        let selection = select_invocation(&audited, argv).ok()?;
        let options = selection.option_scope.as_ref()?;
        if options.ownership_unresolved
            || !options.flags.iter().any(|(_, flag)| {
                matches!(flag.as_str(), "-l" | "--files-with-matches")
            })
            || options.flags.iter().any(|(_, flag)| {
                matches!(flag.as_str(), "-L" | "--files-without-match")
            })
        {
            return None;
        }
        let bound = bind_invocation(&audited, argv, &selection);
        let stdin_only = !bound.operation_semantics_unresolved
            && bound.residuals.is_empty()
            && matches!(
                bound.form_id.as_str(),
                "positional_pattern_search_stdin" | "explicit_pattern_search_stdin"
            )
            && bound.applied_modifiers.iter().all(|modifier| {
                matches!(modifier.as_str(),
                    "filename_output" | "inline_pattern" | "regexp_dialect" | "match_selection" | "as_text")
            })
            && !bound.bound_parameters.iter().any(|parameter| {
                parameter.name.as_str() == "input_paths" && !parameter.values.is_empty()
            })
            // The existing path binding omits stdin sentinels. Do not
            // collapse multiple explicit stdin operands into one record.
            && !argv.args.iter().any(|arg| argument_structure(arg).exact_value() == Some("-"));
        stdin_only.then_some(label)
    }

    pub fn single_text_source(&self) -> Option<String> {
        if self.normalized_command_name != "cat"
            || self.bound.form_id.as_str() != "concatenate"
            || !self.bound.applied_modifiers.is_empty()
        {
            return None;
        }
        self.proven_stream_contract()?;
        self.single_record_argument("source_paths")
    }

    pub fn selected_record_index(&self) -> Option<usize> {
        if self.normalized_command_name != "sed"
            || self.bound.applied_modifiers.iter().any(|modifier| {
                !matches!(modifier.as_str(), "quiet" | "inline_script")
            })
        {
            return None;
        }
        self.proven_stream_contract()?;
        let script = match self.bound.form_id.as_str() {
            "positional_script_transform_stdin_quiet" => self.single_record_argument("script")?,
            "explicit_script_transform_stdin_quiet" => self.single_record_argument("scripts")?,
            _ => return None,
        };
        let address = script.trim_matches([' ', '\t']).strip_suffix('p')?.trim_end_matches([' ', '\t']);
        if !address.bytes().all(|ch| ch.is_ascii_digit()) {
            return None;
        }
        address.parse::<usize>().ok()?.checked_sub(1)
    }

    fn single_record_argument(&self, slot: &str) -> Option<String> {
        let [value] = self.slot_values(slot)? else {
            return None;
        };
        match project_value(&ValueProjection::Identity, value)? {
            SemanticValueResolution::Known(text) => Some(text),
            SemanticValueResolution::Unknown(_) => None,
        }
    }

    /// Project one already-proved newline-delimited record through a pure
    /// AWK field print. An empty input stream is handled by the caller.
    pub fn project_awk_record(&self, record: &str) -> Option<String> {
        if self.normalized_command_name != "awk"
            || self.bound.form_id.as_str() != "positional_program_transform"
            || ["stdin_markers", "input_paths", "input_assignments"].iter().any(|slot| {
                self.slot_values(slot).is_some_and(|values| !values.is_empty())
            })
            || record.contains(['\0', '\n', '\r'])
        {
            return None;
        }
        self.proven_stream_contract()?;
        let field = crate::awk_payload::printed_field(&self.single_record_argument("program")?)?;
        match self.bound.applied_modifiers.as_slice() {
            [] => {
                let value = record.split([' ', '\t']).filter(|s| !s.is_empty()).nth(field);
                return Some(value.unwrap_or_default().to_owned());
            }
            [flag] if flag.as_str() == "field_separator" => {}
            _ => return None,
        }
        let separator = self.single_option_value("field_separator", &["-F", "--field-separator"])?;
        let [separator] = separator.as_bytes() else {
            return None;
        };
        // AWK treats a single nonblank FS character literally. Backslash
        // escape processing is separate from field splitting.
        if !separator.is_ascii_punctuation() || *separator == b'\\' {
            return None;
        }
        Some(record.split(char::from(*separator)).nth(field).unwrap_or_default().to_owned())
    }

    fn grep_line_records(&self, bindings: &SessionBindings) -> Option<TextRecordStream> {
        if !matches!(
            self.bound.form_id.as_str(),
            "positional_pattern_search" | "explicit_pattern_search"
        ) {
            return None;
        }
        let modifiers = &self.bound.applied_modifiers;
        if !modifiers
            .iter()
            .any(|modifier| modifier.as_str() == "line_number")
            || !modifiers.iter().all(|modifier| {
                matches!(
                    modifier.as_str(),
                    "line_number" | "as_text" | "regexp_dialect" | "inline_pattern"
                )
            })
        {
            return None;
        }
        if !modifiers.iter().any(|modifier| modifier.as_str() == "as_text")
            || !matches!(
                bindings.environment_value("GREP_OPTIONS"),
                EnvironmentValueRef::Absent
            )
        {
            return None;
        }
        let [path] = self.slot_values("input_paths")? else {
            return None;
        };
        let Some(SemanticValueResolution::Known(path)) =
            project_value(&ValueProjection::Identity, path)
        else {
            return None;
        };
        if path.is_empty() || path == "-" {
            return None;
        }
        Some(TextRecordStream {
            fields: TextRecordFields::DelimitedDecimalPrefix { delimiter: b':' },
            max_records: None,
        })
    }

    fn cut_first_field(&self, mut records: TextRecordStream) -> Option<TextRecordStream> {
        let TextRecordFields::DelimitedDecimalPrefix { delimiter } = records.fields else {
            return None;
        };
        if self.bound.form_id.as_str() != "select_fields_stdin"
            || self
                .slot_values("input_paths")
                .is_some_and(|paths| !paths.is_empty())
        {
            return None;
        }
        if !self
            .bound
            .applied_modifiers
            .iter()
            .all(|modifier| matches!(modifier.as_str(), "selection" | "delimiter"))
        {
            return None;
        }
        let (Some(selected), Some(separator)) = (
            self.single_option_value("selection_list", &["-f", "--fields"]),
            self.single_option_value("delimiter_value", &["-d", "--delimiter"]),
        ) else {
            return None;
        };
        if selected != "1" || separator.as_bytes() != [delimiter] {
            return None;
        }
        records.fields = TextRecordFields::Decimal;
        Some(records)
    }

    fn slot_values(&self, slot: &str) -> Option<&[BoundValue]> {
        self.bound
            .bound_parameters
            .iter()
            .find(|p| p.name.as_str() == slot)
            .map(|p| p.values.as_slice())
    }

    fn single_option_value(&self, slot: &str, flags: &[&str]) -> Option<String> {
        let [
            value @ BoundValue::Argument {
                binding_source: ArgumentBindingSource::MatchedModifierFlag { flag_name, .. },
                ..
            },
        ] = self.slot_values(slot)?
        else {
            return None;
        };
        if !flags.contains(&flag_name.as_str()) {
            return None;
        }
        match project_value(&ValueProjection::Identity, value)? {
            SemanticValueResolution::Known(value) => Some(value),
            SemanticValueResolution::Unknown(_) => None,
        }
    }
}

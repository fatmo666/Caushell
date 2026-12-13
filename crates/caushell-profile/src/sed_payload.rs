//! Bounded lexical effect decoder, not a regex engine or sed interpreter.
//! GNU sed compile.c and the GNU/POSIX command grammar guide delimiters,
//! bracket expressions, text continuations and newline-terminated filenames.
//! Unknown syntax invalidates the whole result; branch reachability is not
//! used to erase writes (GNU sed opens w targets while compiling).
use crate::ProjectionUnknownReason;

pub(crate) fn separate_backup_suffix(
    profile: &crate::CommandProfile,
    projection: &crate::ProjectedInvocation,
    selection: &crate::InvocationSelection<'_>,
) -> Option<String> {
    if selection.form.id.as_str() != "positional_script_transform_in_place"
        || profile.primary_name() != "sed"
        || profile.trust.source != crate::ProfileSourceKind::BuiltIn
    {
        return None;
    }
    let options = selection.option_scope.as_ref()?;
    let &[suffix, _, ..] = options.positionals.as_deref()? else {
        return None;
    };
    let flag = suffix.checked_sub(1)?;
    let in_place = selection.modifiers.iter().find(|m| m.id.as_str() == "in_place")?;
    if in_place.option_flag_indices.as_deref()? != [flag]
        || crate::argument_structure(&projection.args[flag]).exact_value()? != "-i"
    {
        return None;
    }
    let word = crate::argument_structure(&projection.args[suffix]);
    let value = word.exact_value()?;
    // With attached-only -i, an invalid first command stops compilation
    // before any effects. Only the separate-suffix interpretation can run.
    let first = *value.as_bytes().first()?;
    (first.is_ascii_punctuation()
        && !b"#;/\\${}!:=-".contains(&first)
        && !value.contains(['/', '\\', '*', '\0']))
        .then(|| value.to_owned())
}

pub(crate) fn add_backup_writes(bound: &mut crate::BoundInvocation, suffix: &str) {
    use crate::{DerivedPathSource, DerivedPathTarget, EffectKind, EffectTarget, PathPurpose};
    for index in 0..bound.effects.len() {
        let effect = &bound.effects[index];
        let EffectTarget::Slot(slot) = &effect.target else { continue };
        if effect.kind == EffectKind::WritePath
            && matches!(slot.as_str(), "input_paths" | "in_place_dash_paths")
        {
            let mut backup = effect.clone();
            backup.target = EffectTarget::DerivedPath(DerivedPathTarget {
                source: DerivedPathSource::Slot(slot.clone()),
                root: None,
                rule: caushell_types::DerivedPathRule::AppendSuffix { suffix: suffix.into() },
                purpose: Some(PathPurpose::GenericOperand),
            });
            bound.effects.push(backup);
        }
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct SedTargets {
    pub reads: Vec<(usize, String)>,
    pub writes: Vec<(usize, String)>,
    pub executions: Vec<usize>,
    pub stdout_emissions: Vec<usize>,
}

/// A quoted decimal capture can only supply the first numeric address. With
/// no record the leading comma is invalid; with multiple records the first
/// bare address has no command. Neither case introduces another operation.
pub(crate) fn decimal_range_is_print_only(suffix: &str, max_records: Option<u64>) -> bool {
    let Some(end) = suffix.strip_prefix(',').and_then(|text| text.strip_suffix('p')) else {
        return false;
    };
    let end = end.strip_prefix('+').unwrap_or(end);
    if end.is_empty() || !end.bytes().all(|byte| byte.is_ascii_digit()) {
        return false;
    }
    if max_records.is_none_or(|count| count > 1) {
        // The parser must stop on a bare first address, even when another
        // address eventually forms a valid range with the literal suffix.
        if decode(&format!("1\n2{suffix}"), 512, 1).is_ok() {
            return false;
        }
    }
    decode(&format!("1{suffix}"), 512, 1).is_ok_and(|targets| {
        targets.reads.is_empty() && targets.writes.is_empty() && targets.executions.is_empty()
    })
}

pub(crate) fn decode(text: &str, max_bytes: usize, max_operations: usize) -> Result<SedTargets> {
    if text.len() > max_bytes {
        return Err(ProjectionUnknownReason::PayloadBudgetExceeded);
    }
    if text.contains('\0') {
        return Err(ProjectionUnknownReason::InvalidPayload);
    }
    Parser {
        text,
        pos: 0,
        count: 0,
        depth: 0,
        max_operations,
        targets: SedTargets::default(),
    }
    .parse()
}

struct Parser<'a> {
    text: &'a str,
    pos: usize,
    count: usize,
    depth: usize,
    max_operations: usize,
    targets: SedTargets,
}
type Result<T> = std::result::Result<T, ProjectionUnknownReason>;
fn invalid<T>() -> Result<T> {
    Err(ProjectionUnknownReason::InvalidPayload)
}

impl Parser<'_> {
    fn peek(&self) -> Option<u8> {
        self.text.as_bytes().get(self.pos).copied()
    }
    fn take(&mut self) -> Result<u8> {
        let c = self.peek().ok_or(ProjectionUnknownReason::InvalidPayload)?;
        self.pos += 1;
        Ok(c)
    }
    fn blanks(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t')) {
            self.pos += 1;
        }
    }
    fn integer(&mut self) -> bool {
        let start = self.pos;
        while self.peek().is_some_and(|c| c.is_ascii_digit()) {
            self.pos += 1;
        }
        self.pos != start
    }
    fn end_command(&mut self) -> Result<()> {
        self.blanks();
        if matches!(self.peek(), None | Some(b';' | b'\n' | b'}' | b'#')) {
            Ok(())
        } else {
            invalid()
        }
    }
    fn line(&mut self) -> &'_ str {
        let start = self.pos;
        while !matches!(self.peek(), None | Some(b'\n')) {
            self.pos += 1;
        }
        &self.text[start..self.pos]
    }
    // The delimiter inside a bracket expression is regex data, including in
    // a POSIX class/collation/equivalence expression. No regex is evaluated.
    fn bracket(&mut self) -> Result<()> {
        if self.peek() == Some(b'^') {
            self.pos += 1;
        }
        if self.peek() == Some(b']') {
            self.pos += 1;
        }
        loop {
            match self.take()? {
                b']' => return Ok(()),
                b'\n' => return invalid(),
                b'\\' => {
                    self.take()?;
                }
                b'[' if matches!(self.peek(), Some(b':' | b'.' | b'=')) => {
                    let marker = self.take()?;
                    loop {
                        let c = self.take()?;
                        if c == b'\n' {
                            return invalid();
                        }
                        if c == marker && self.peek() == Some(b']') {
                            self.pos += 1;
                            break;
                        }
                    }
                }
                _ => {}
            }
        }
    }
    fn delimited(&mut self, delimiter: u8, regex: bool) -> Result<()> {
        if delimiter >= 128 || matches!(delimiter, b'\n' | b'\\' | 0) {
            return invalid();
        }
        loop {
            match self.take()? {
                c if c == delimiter => return Ok(()),
                b'\n' => return invalid(),
                b'\\' => {
                    self.take()?;
                }
                b'[' if regex => self.bracket()?,
                _ => {}
            }
        }
    }
    fn address(&mut self, second: bool) -> Result<bool> {
        self.blanks();
        match self.peek() {
            Some(c) if c.is_ascii_digit() => {
                self.integer();
                self.blanks();
                if self.peek() == Some(b'~') {
                    self.pos += 1;
                    self.blanks();
                    if !self.integer() {
                        return invalid();
                    }
                }
            }
            Some(b'$') => self.pos += 1,
            Some(b'/' | b'\\') => {
                let delimiter = if self.take()? == b'\\' {
                    self.take()?
                } else {
                    b'/'
                };
                self.delimited(delimiter, true)?;
                while matches!(self.peek(), Some(b'I' | b'M')) {
                    self.pos += 1;
                }
            }
            Some(b'+' | b'~') if second => {
                self.pos += 1;
                self.blanks();
                if !self.integer() {
                    return invalid();
                }
            }
            _ => return Ok(false),
        }
        Ok(true)
    }
    fn filename(&mut self) -> Result<String> {
        self.blanks();
        // GNU read_filename retains everything through newline, including
        // quotes, backslashes, spaces, # and ;. Never shell-expand it again.
        let filename = self.line();
        if filename.is_empty() {
            return invalid();
        }
        Ok(filename.to_string())
    }
    fn text_line(&mut self) -> Result<()> {
        self.blanks();
        if self.peek() == Some(b'\\') {
            self.pos += 1;
            if self.peek() == Some(b'\n') {
                self.pos += 1;
            } else if self.peek().is_none() {
                return Ok(());
            } else {
                return invalid();
            }
        }
        while let Some(c) = self.peek() {
            self.pos += 1;
            if c == b'\\' {
                self.take()?;
            } else if c == b'\n' {
                break;
            }
        }
        Ok(())
    }
    fn substitution(&mut self, offset: usize) -> Result<()> {
        let delimiter = self.take()?;
        let remaining = &self.text.as_bytes()[self.pos..];
        if matches!(delimiter, b' ' | b'\t')
            && !remaining.is_empty()
            && remaining.iter().all(u8::is_ascii_graphic)
            && !remaining.ends_with(b"\\")
        {
            // A blank immediately after s is the delimiter. This terminal
            // pattern cannot close or reach any flags. Retain the effects
            // already seen, including output files opened during compilation.
            self.pos = self.text.len();
            return Ok(());
        }
        self.delimited(delimiter, true)?;
        self.delimited(delimiter, false)?;
        loop {
            self.blanks();
            match self.peek() {
                None | Some(b';' | b'\n' | b'}' | b'#') => return Ok(()),
                Some(b'p') => {
                    self.pos += 1;
                    self.targets.stdout_emissions.push(offset);
                }
                Some(b'g' | b'i' | b'I' | b'm' | b'M') => self.pos += 1,
                Some(b'e') => {
                    self.pos += 1;
                    self.targets.executions.push(offset);
                }
                Some(b'w') => {
                    self.pos += 1;
                    let filename = self.filename()?;
                    self.targets.writes.push((offset, filename));
                    return Ok(());
                }
                Some(c) if c.is_ascii_digit() => {
                    self.integer();
                }
                _ => return invalid(),
            }
        }
    }
    fn label(&mut self) -> Result<()> {
        self.blanks();
        while !matches!(
            self.peek(),
            None | Some(b';' | b'\n' | b'}' | b'#' | b' ' | b'\t')
        ) {
            self.pos += 1;
        }
        self.end_command()
    }
    fn parse(mut self) -> Result<SedTargets> {
        while self.pos < self.text.len() {
            while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b';')) {
                self.pos += 1;
            }
            if self.peek().is_none() {
                break;
            }
            let offset = self.pos;
            if self.address(false)? {
                self.blanks();
                if self.peek() == Some(b',') {
                    self.pos += 1;
                    if !self.address(true)? {
                        return invalid();
                    }
                }
            }
            self.blanks();
            if self.peek() == Some(b'!') {
                self.pos += 1;
                self.blanks();
            }
            let command = self.take()?;
            self.count += 1;
            if self.count > self.max_operations {
                return Err(ProjectionUnknownReason::PayloadBudgetExceeded);
            }
            match command {
                b'#' => {
                    self.line();
                }
                b'{' => self.depth += 1,
                b'}' => {
                    if self.depth == 0 {
                        return invalid();
                    }
                    self.depth -= 1;
                    self.end_command()?;
                }
                b's' => self.substitution(offset)?,
                b'y' => {
                    let delimiter = self.take()?;
                    self.delimited(delimiter, false)?;
                    self.delimited(delimiter, false)?;
                    self.end_command()?;
                }
                b'a' | b'i' | b'c' => {
                    self.targets.stdout_emissions.push(offset);
                    self.text_line()?;
                }
                b'e' => {
                    self.targets.executions.push(offset);
                    self.targets.stdout_emissions.push(offset);
                    self.text_line()?;
                }
                b'r' | b'R' => {
                    self.targets.stdout_emissions.push(offset);
                    let filename = self.filename()?;
                    self.targets.reads.push((offset, filename));
                }
                b'w' | b'W' => {
                    let filename = self.filename()?;
                    self.targets.writes.push((offset, filename));
                }
                b':' | b'b' | b't' | b'T' | b'v' => self.label()?,
                b'q' | b'Q' | b'l' | b'L' => {
                    if matches!(command, b'l' | b'L') {
                        self.targets.stdout_emissions.push(offset);
                    }
                    self.blanks();
                    self.integer();
                    self.end_command()?;
                }
                b'd' | b'D' | b'F' | b'g' | b'G' | b'h' | b'H' | b'n' | b'N' | b'p' | b'P'
                | b'z' | b'x' | b'=' => {
                    if matches!(command, b'F' | b'p' | b'P' | b'=') {
                        self.targets.stdout_emissions.push(offset);
                    }
                    self.end_command()?;
                }
                _ => return invalid(),
            }
        }
        if self.depth != 0 {
            return invalid();
        }
        Ok(self.targets)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn parse(s: &str) -> Result<SedTargets> {
        decode(s, 65536, 4096)
    }
    #[test]
    fn unterminated_blank_pattern_retains_only_preceding_effects() {
        for script in ["/x/s /x//g", "/x/s\t/x//g"] {
            assert_eq!(parse(script).unwrap(), SedTargets::default());
        }
        let targets = parse("w retained\n/x/s /x//g").unwrap();
        assert_eq!(targets.writes, vec![(0, "retained".into())]);
        let targets = parse("s A B w retained").unwrap();
        assert_eq!(targets.writes, vec![(0, "retained".into())]);
        assert!(parse("s /x//g\\").is_err());
        assert!(parse("s /x//g\nw retained").is_err());
    }
    #[test]
    fn ordinary_programs_and_effect_like_data_have_no_hidden_effects() {
        for script in [
            "s/e/w/g",
            r"s|a\|b|e/w|g",
            "/[a/;ew]/p",
            r"\|e;w|p",
            "# e; w /etc/file",
            "a e;w /etc/file",
            "a\\\nw /etc/file",
            "y/ew/we/",
            ":e;s/foo/bar/g;te",
            "1,4!{p;d;}",
            "1~2p",
            "1,+2p",
            "1,~2p",
            "s/[[:alpha:]/]/w;ee/g",
            "s/[]/]/w/g",
            "s/a/b/\np",
        ] {
            let t = parse(script).unwrap();
            assert!(
                t.reads.is_empty() && t.writes.is_empty() && t.executions.is_empty(),
                "{script}"
            );
        }
    }
    #[test]
    fn filenames_are_literal_and_newline_terminated_not_shell_or_semicolon_split() {
        let t = parse("1w $X ; # data\nR /etc/hosts\ns/a/b/w output\nW /opt/out ").unwrap();
        assert_eq!(
            t.writes.iter().map(|(_, p)| p.as_str()).collect::<Vec<_>>(),
            ["$X ; # data", "output", "/opt/out "]
        );
        assert_eq!(t.reads[0].1, "/etc/hosts");
        assert!(t.executions.is_empty());
    }
    #[test]
    fn executable_modes_are_marked_without_claiming_pattern_space_is_shell_source() {
        for script in ["e", "1e exec /bin/sh 1>&0", "s/a/b/e", "s/a/b/epw output"] {
            assert!(!parse(script).unwrap().executions.is_empty(), "{script}");
        }
    }
    #[test]
    fn errors_and_limits_never_return_a_safe_partial_result() {
        for script in [
            "s/a/b",
            "s/[abc/a/",
            "{p",
            "p}",
            "w",
            "s/a/b/unknown",
            "w safe\nunknown",
            "p\0",
        ] {
            assert!(parse(script).is_err(), "{script}");
        }
        assert_eq!(
            decode("p;p", 3, 1),
            Err(ProjectionUnknownReason::PayloadBudgetExceeded)
        );
        assert!(decode("p;p", 3, 2).is_ok());
        assert_eq!(
            decode("p;p", 2, 2),
            Err(ProjectionUnknownReason::PayloadBudgetExceeded)
        );
    }
    #[test]
    fn later_writes_are_not_erased_by_quit_or_branches() {
        for script in ["q;w /opt/out", "b end\nw /opt/out\n:end"] {
            assert_eq!(parse(script).unwrap().writes[0].1, "/opt/out");
        }
    }
    #[test]
    fn explicit_output_is_distinct_from_pattern_data_and_file_writes() {
        for script in ["s/p/p/", "h;g;d", "w local", "q", "Q", "# p", ""] {
            assert!(
                parse(script).unwrap().stdout_emissions.is_empty(),
                "{script}"
            );
        }
        for script in [
            "p",
            "P",
            "s/a/b/p",
            "a p",
            "i p",
            "c p",
            "r input",
            "R input",
            "e",
            "l",
            "L",
            "=",
            "F",
            "b end;p;:end",
        ] {
            assert!(
                !parse(script).unwrap().stdout_emissions.is_empty(),
                "{script}"
            );
        }
    }
}

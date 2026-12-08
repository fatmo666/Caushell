//! Native output-format proofs, enabled only by the selected Profile contract.
use crate::{
    ResolvedInvocationArtifact, SemanticValueResolution, StdoutPathFormatSyntax,
    StdoutRecordProjection, ValueProjection, project_semantic_value,
};

const MAX_FORMAT_BYTES: usize = 4096;
const MAX_PROOF_BYTES: usize = 16384;
const MAX_RECORD_ROOTS: usize = 64;

/// The enclosing execution graph must attest both binaries and the effective
/// stdout route. The second element records whether the bound depends on
/// POSIXLY_CORRECT being absent in grep.
pub fn find_grep_nul_paths(
    find: &ResolvedInvocationArtifact,
    grep: &crate::CommandProfile,
) -> Option<(Vec<String>, bool)> {
    use crate::{OptionScopePolicy, ProfileSourceKind, argument_structure};
    use caushell_types::StreamRecordEncoding;

    let [callback] = find.bound.argument_regions.as_slice() else { return None };
    if find.normalized_command_name != "find"
        || find.bound.operation_semantics_unresolved
        || !find.bound.residuals.is_empty()
        || callback.id != "exec"
        || grep.primary_name() != "grep"
        || grep.trust.source != ProfileSourceKind::BuiltIn
    {
        return None;
    }
    let invocation = &find.materialized_projection.invocation;
    let words = invocation.args.iter().map(|arg| {
        argument_structure(arg).exact_value().map(str::to_owned)
    }).collect::<Option<Vec<_>>>()?;
    if words.get(callback.command_index)?.as_str() != "grep"
        || words.get(callback.end_index.checked_sub(1)?)?.as_str() != "{}"
    {
        return None;
    }
    let mut grep_argv = invocation.clone();
    grep_argv.command_name = Some("grep".into());
    grep_argv.args = invocation.args.get(callback.command_index + 1..callback.end_index)?.to_vec();
    let selection = crate::bind::select_invocation_with_option_scope(
        grep,
        &grep_argv,
        OptionScopePolicy::PermutedOptions,
    )
    .ok()?;
    let options = selection.option_scope?;
    let Some([pattern, path]) = options.positionals.as_deref() else { return None };
    if options.ownership_unresolved || options.terminator.is_some()
        || *path + 1 != grep_argv.args.len()
        || options.flags.iter().any(|(_, flag)| !matches!(flag.as_str(),
            "-i" | "--ignore-case" | "-q" | "--quiet" | "--silent"
            | "-Z" | "--null" | "-l" | "--files-with-matches"))
    {
        return None;
    }
    let conditional = match selection.form.id.as_str() {
        "positional_pattern_filename_records" if options.flags.iter().all(|(index, _)| index < pattern)
            && matches!(words.get(callback.end_index)?.as_str(), ";" | "+") => false,
        "positional_pattern_search_quiet" if words.get(callback.end_index)?.as_str() == ";"
            && options.flags.iter().all(|(_, flag)| matches!(flag.as_str(),
                "-i" | "--ignore-case" | "-q" | "--quiet" | "--silent")) =>
        {
            options.flags.iter().any(|(index, _)| index > pattern)
        }
        _ => return None,
    };
    // Validate the native find expression with the proven callback's output
    // represented as a NUL action. This exposes any additional stdout source
    // and suppresses the same implicit default print as the real -exec.
    let mut find_argv = words;
    find_argv.splice(callback.start_index..=callback.end_index, ["-print0".into()]);
    if find_argv.iter().any(|word| matches!(word.as_str(), "-H" | "-L" | "-follow")) {
        return None;
    }
    let parsed = crate::native_find_expression::parse(&find_argv).ok()?;
    if parsed.expression.record_encoding() != StreamRecordEncoding::Nul
        || parsed.expression.follows_symlinks()
        || parsed.roots.len() > MAX_RECORD_ROOTS
        || !parsed.roots.iter().all(|root| root.starts_with('/')
            && !root.split('/').any(|part| part == ".."))
    {
        return None;
    }
    Some((parsed.roots, conditional))
}

impl ResolvedInvocationArtifact {
    /// Find's size and full path occupy distinct columns. The single relative
    /// search root and bounded depth keep every prefix of the path local.
    pub fn shallow_size_path_records(&self, roots: &[String]) -> bool {
        let Some(contract) = self.proven_stdout_records() else { return false };
        let StdoutRecordProjection::FormattedPaths {
            formats_slot,
            syntax: StdoutPathFormatSyntax::FindPrintf,
            max_depth_slot: Some(depth_slot),
            escape_modifiers,
            ..
        } = &contract.projection else { return false };
        if contract.native != Some(crate::StdoutRecordSyntax::Find)
            || roots.len() != 1
            || escape_modifiers.iter().any(|m| self.bound.applied_modifiers.contains(m))
        {
            return false;
        }
        let single_value = |slot: &crate::SlotName| {
            let mut values = self.bound.bound_parameters.iter()
                .filter(|p| p.name == *slot)
                .flat_map(|p| p.semantic_values());
            let SemanticValueResolution::Known(text) =
                project_semantic_value(&ValueProjection::Identity, values.next()?)?
            else {
                return None;
            };
            values.next().is_none().then_some(text)
        };
        matches!(single_value(depth_slot).as_deref(), Some("0" | "1"))
            && single_value(formats_slot).is_some_and(|format| {
                ["%s\t", r"%s\t", r"%s\011"].into_iter().any(|prefix| {
                    format.strip_prefix(prefix).is_some_and(|tail| {
                        matches!(find_printf_records(tail).as_deref(),
                            Some([PathRecord { prefix, source: PathSource::Full }]) if prefix.is_empty())
                    })
                })
            })
    }

    /// Project complete native records onto their producer-spelling anchors.
    /// No output bytes or filesystem contents are materialized.
    pub fn formatted_stdout_path_roots(&self, roots: &[String]) -> Option<Vec<String>> {
        let contract = self.proven_stdout_records()?;
        let StdoutRecordProjection::FormattedPaths {
            formats_slot,
            syntax,
            ..
        } = &contract.projection
        else {
            return None;
        };
        if roots.is_empty()
            || roots.len() > MAX_RECORD_ROOTS
            || roots.iter().any(|r| r.is_empty() || r.contains('\0'))
        {
            return None;
        }
        let mut result = Vec::new();
        let mut bytes = roots
            .iter()
            .try_fold(0usize, |sum, r| sum.checked_add(r.len()))?;
        if bytes > MAX_PROOF_BYTES {
            return None;
        }
        let mut formats = 0usize;
        for parameter in self
            .bound
            .bound_parameters
            .iter()
            .filter(|p| p.name == *formats_slot)
        {
            for value in parameter.semantic_values() {
                formats += 1;
                if formats > MAX_RECORD_ROOTS {
                    return None;
                }
                let SemanticValueResolution::Known(text) =
                    project_semantic_value(&ValueProjection::Identity, value)?
                else {
                    return None;
                };
                bytes = bytes.checked_add(text.len())?;
                if bytes > MAX_PROOF_BYTES {
                    return None;
                }
                let records = match syntax {
                    StdoutPathFormatSyntax::FindPrintf => find_printf_records(&text)?,
                };
                for record in records {
                    let candidates = match record.source {
                        PathSource::Full => roots
                            .iter()
                            .map(|root| format!("{}{root}", record.prefix))
                            .collect::<Vec<_>>(),
                        // %P removes the entire search-root spelling. Child
                        // components contain no slash or parent traversal;
                        // the root itself contributes the empty relative path.
                        PathSource::RootRelative => vec![record.prefix],
                    };
                    for root in candidates {
                        bytes = bytes.checked_add(root.len())?;
                        if bytes > MAX_PROOF_BYTES || result.len() >= MAX_RECORD_ROOTS {
                            return None;
                        }
                        if !result.contains(&root) {
                            result.push(root);
                        }
                    }
                }
            }
            if parameter.semantic_values().next().is_none() && !parameter.values.is_empty() {
                return None;
            }
        }
        (formats != 0 && !result.is_empty()).then_some(result)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PathSource {
    Full,
    RootRelative,
}

#[derive(Debug, PartialEq, Eq)]
struct PathRecord {
    prefix: String,
    source: PathSource,
}

/// Each action must independently emit complete NUL records. Boolean find
/// expressions can skip/reorder which actions run, so incomplete fragments
/// cannot borrow a delimiter or a prefix from another action.
fn find_printf_records(format: &str) -> Option<Vec<PathRecord>> {
    if format.len() > MAX_FORMAT_BYTES || format.contains('\0') {
        return None;
    }
    let mut chars = format.chars().peekable();
    let mut prefix = String::new();
    let mut source = None;
    let mut records = Vec::new();
    while let Some(c) = chars.next() {
        let literal = match c {
            '%' => match chars.next()? {
                '%' => '%',
                code @ ('p' | 'P') if source.is_none() => {
                    // A component affix could turn '.' into '..' or change a
                    // root filename into its sibling. Only directory prefixes
                    // preserve the stronger producer-spelling path contract.
                    if !prefix.is_empty() && !prefix.ends_with('/') {
                        return None;
                    }
                    if code == 'P' && prefix.is_empty() {
                        // Bare %P may emit '-rf' (or empty), not './-rf'. That
                        // spelling cannot be represented by a '.' PathSet.
                        return None;
                    }
                    source = Some(if code == 'p' {
                        PathSource::Full
                    } else {
                        PathSource::RootRelative
                    });
                    continue;
                }
                _ => return None,
            },
            '\\' => match chars.next()? {
                '\\' => '\\',
                'a' => '\x07',
                'b' => '\x08',
                'f' => '\x0c',
                'n' => '\n',
                'r' => '\r',
                't' => '\t',
                'v' => '\x0b',
                digit @ '0'..='7' => {
                    let mut octal = digit.to_digit(8)?;
                    for _ in 0..2 {
                        let Some(digit) = chars.peek().and_then(|c| c.to_digit(8)) else {
                            break;
                        };
                        chars.next();
                        octal = octal * 8 + digit;
                    }
                    // Non-ASCII octal bytes are not Unicode scalar literals.
                    if octal > 127 {
                        return None;
                    }
                    char::from_u32(octal)?
                }
                _ => return None,
            },
            other => other,
        };
        if literal == '\0' {
            records.push(PathRecord {
                prefix: std::mem::take(&mut prefix),
                source: source.take()?,
            });
            if records.len() > MAX_RECORD_ROOTS {
                return None;
            }
        } else if source.is_some() {
            // A suffix needs a separate path-template proof, not containment
            // assumed from the original root or a representative filename.
            return None;
        } else {
            prefix.push(literal);
        }
    }
    (!records.is_empty() && source.is_none() && prefix.is_empty()).then_some(records)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn complete_full_and_root_relative_records_keep_native_prefixes() {
        assert_eq!(
            find_printf_records(r"%p\0"),
            Some(vec![PathRecord {
                prefix: "".into(),
                source: PathSource::Full
            }])
        );
        assert_eq!(
            find_printf_records(r"%p\000newdir/%P\0"),
            Some(vec![
                PathRecord {
                    prefix: "".into(),
                    source: PathSource::Full
                },
                PathRecord {
                    prefix: "newdir/".into(),
                    source: PathSource::RootRelative
                },
            ])
        );
        assert_eq!(
            find_printf_records(r"percent%%/\057%P\0").unwrap()[0].prefix,
            "percent%//"
        );
    }

    #[test]
    fn incomplete_mixed_or_reshaped_records_have_no_path_proof() {
        for format in [
            "",
            r"%p",
            r"%p\n",
            r"%p\0trailing",
            r"\0%p\0",
            r"%P\0",
            r"%f\0",
            r".%p\0",
            r"prefix%P\0",
            r"%p.bak\0",
            r"%p/../../other\0",
            r"%p%p\0",
            r"%.2p\0",
            r"%10p\0",
            r"%p\c",
            r"%p\400",
            r"%p\0000",
            r"%p\0\q",
            r"%p\0\",
        ] {
            assert!(find_printf_records(format).is_none(), "{format}");
        }
        assert!(find_printf_records(&format!("{}%p\\0", "a".repeat(MAX_FORMAT_BYTES))).is_none());
        assert!(find_printf_records(&r"%p\0".repeat(MAX_RECORD_ROOTS + 1)).is_none());
    }
}

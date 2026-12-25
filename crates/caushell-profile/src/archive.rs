#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchiveInvocation {
    pub archive: String,
    pub directories: Vec<String>,
    pub compressed: bool,
    pub strip_components: usize,
    pub prefix_replacements: Vec<(String, String)>,
    /// Each filter uses the directory in effect at its position in argv.
    pub member_filters: Vec<(usize, String)>,
}

impl ArchiveInvocation {
    pub fn output_name(&self, name: &str) -> Option<String> {
        let mut name = name.to_owned();
        for (from, to) in &self.prefix_replacements {
            if name.starts_with(from) {
                name.replace_range(..from.len(), to);
            }
        }
        let mut rest = name.as_str();
        for _ in 0..self.strip_components {
            rest = rest.trim_start_matches('/').split_once('/')?.1;
        }
        (!rest.is_empty()).then(|| rest.to_owned())
    }
}

// A literal prefix replacement keeps the first component nonempty and preserves separators.
fn prefix_replacement(expression: &str) -> Option<(String, String)> {
    let mut rest = expression.strip_prefix('s')?.chars();
    let sep = rest.next()?;
    let mut parts = rest.as_str().split(sep);
    let from = parts.next()?.strip_prefix('^')?;
    let to = parts.next()?;
    let literal = |s: &str| {
        !s.is_empty()
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    };
    (parts.next()?.is_empty() && parts.next().is_none() && literal(from) && literal(to))
        .then(|| (from.to_owned(), to.to_owned()))
}

pub fn gnu_tar_extractions(
    resolved: &crate::ResolvedInvocationArtifact,
    bindings: &crate::SessionBindings,
) -> Result<Vec<ArchiveInvocation>, &'static str> {
    let args = &resolved.materialized_projection.invocation.args;
    let mut argv = Vec::with_capacity(args.len());
    let mut fields = Vec::new();
    let mut iteration = None;
    for (i, arg) in args.iter().enumerate() {
        let field = crate::argument_structure(arg);
        if let Some(value) = field.exact_value() {
            argv.push(value.to_owned());
            continue;
        }
        let Some(caushell_types::RuntimeArgumentDomain::LiteralSet { .. }) =
            &arg.runtime_argument_domain
        else {
            return Err("archive argv is incomplete");
        };
        let Some((variable, values, false)) = resolved
            .projection
            .args
            .iter()
            .find(|raw| raw.span == arg.span && raw.text == arg.text)
            .and_then(|raw| crate::materialize::ordered_loop_fields(raw, bindings))
        else {
            return Err("archive argv is incomplete");
        };
        let key = (variable, values.len());
        if field.fields != crate::ArgumentFieldCount::ExactlyOne
            || iteration.as_ref().is_some_and(|prior| prior != &key)
        {
            return Err("archive fields do not share one iteration");
        }
        iteration = Some(key);
        fields.push((i, values));
        argv.push(String::new());
    }
    (0..iteration.map_or(1, |(_, count)| count))
        .map(|n| {
            for (index, values) in &fields {
                argv[*index].clone_from(&values[n]);
            }
            gnu_tar_extraction(&argv)
        })
        .collect()
}

pub fn gnu_tar_extraction(argv: &[String]) -> Result<ArchiveInvocation, &'static str> {
    if argv.len() > 4096 || argv.iter().map(String::len).sum::<usize>() > 65_536 {
        return Err("archive option budget exceeded");
    }
    let argv = crate::option_environment::modern_tar_argv(argv)
        .ok_or("unsupported old-style archive options")?;
    let mut archive = None;
    let mut directories = Vec::new();
    let mut member_filters = Vec::new();
    let mut compressed = false;
    let mut strip_components = 0;
    let mut prefix_replacements = Vec::new();
    let mut options = true;
    let mut extracts = 0;
    let mut force_local = false;
    let mut index = 0;
    while index < argv.len() {
        let arg = &argv[index];
        if options && arg == "--" {
            options = false;
            index += 1;
            continue;
        }
        if !options || !arg.starts_with('-') || arg == "-" {
            member_filters.push((directories.len(), arg.clone()));
            index += 1;
            continue;
        }
        let mut operand = |attached: &str| -> Result<String, &'static str> {
            if !attached.is_empty() {
                return Ok(attached.into());
            }
            index += 1;
            argv.get(index)
                .cloned()
                .ok_or("archive option has no operand")
        };
        if let Some(long) = arg.strip_prefix("--") {
            let (flag, attached) = long
                .split_once('=')
                .map(|(flag, value)| (flag, Some(value)))
                .unwrap_or((long, None));
            match (flag, attached) {
                ("extract" | "get", None) => extracts += 1,
                ("verbose", None) => {}
                (
                    "gzip" | "ungzip" | "bzip2" | "xz" | "zstd" | "lzma" | "lzip" | "lzop"
                    | "compress",
                    None,
                ) => compressed = true,
                ("force-local", None) => force_local = true,
                ("strip-components", _) => {
                    let value = match attached {
                        Some(value) => value.into(),
                        None => operand("")?,
                    };
                    strip_components = value.parse().map_err(|_| "invalid component count")?;
                }
                ("transform" | "xform", _) => {
                    let expr = match attached {
                        Some(value) => value.into(),
                        None => operand("")?,
                    };
                    prefix_replacements
                        .push(prefix_replacement(&expr).ok_or("unsupported archive transform")?);
                }
                ("file", _) => {
                    let value = match attached {
                        Some(value) => value.into(),
                        None => operand("")?,
                    };
                    if archive.replace(value).is_some() {
                        return Err("multiple archives are unsupported");
                    }
                }
                ("directory", _) => directories.push(match attached {
                    Some(value) => value.into(),
                    None => operand("")?,
                }),
                _ => return Err("unsupported archive extraction option or transform"),
            }
        } else if let Some(short) = arg.strip_prefix('-').filter(|s| !s.is_empty()) {
            for (offset, letter) in short.char_indices() {
                match letter {
                    'x' => extracts += 1,
                    'v' => {}
                    'z' | 'j' | 'J' | 'Z' => compressed = true,
                    'f' | 'C' => {
                        let value = operand(&short[offset + 1..])?;
                        if letter == 'f' {
                            if archive.replace(value).is_some() {
                                return Err("multiple archives are unsupported");
                            }
                        } else {
                            directories.push(value);
                        }
                        break;
                    }
                    _ => return Err("unsupported archive extraction option or transform"),
                }
            }
        }
        index += 1;
    }
    let archive = archive.ok_or("archive input is not explicit")?;
    if extracts != 1
        || archive.is_empty()
        || archive == "-"
        || (!force_local && archive.contains(':'))
        || archive.contains('\0')
        || directories.iter().any(|p| p.is_empty() || p.contains('\0'))
    {
        return Err("archive source or operation is not a local file extraction");
    }
    Ok(ArchiveInvocation {
        archive,
        directories,
        compressed,
        strip_components,
        prefix_replacements,
        member_filters,
    })
}
use crate::{
    BoundInvocation, CommandProfile, EffectKind, EffectTarget, ExecutionEnvironment,
    OptionEnvironmentSyntax, ProfileSourceKind,
};

/// Bind the output of a create form without an explicit archive operand.
pub(crate) fn bind_archive_output_from_tape(
    profile: &CommandProfile,
    environment: &ExecutionEnvironment<'_>,
    bound: &mut BoundInvocation,
) {
    if profile.trust.source != ProfileSourceKind::BuiltIn
        || !profile.option_environment.as_ref().is_some_and(|options| {
            options.syntax == OptionEnvironmentSyntax::GnuTar
        })
        || !matches!(bound.form_id.as_str(), "create_default_archive" | "create_default_archive_old_style")
        || bound.operation_semantics_unresolved
        || !bound.residuals.is_empty()
    {
        return;
    }
    let Ok(tape) = environment.scalar("TAPE") else {
        return;
    };
    let archive = tape.unwrap_or("-");
    if archive.is_empty() || archive.contains([':', '\0', '\n', '\r']) {
        return;
    }
    bound.effects.retain_mut(|effect| {
        if effect.kind == EffectKind::WritePath
            && let EffectTarget::ConfiguredPath(target) = &mut effect.target
            && target.sources.is_empty()
            && target.default_value.is_none()
        {
            if archive == "-" {
                return false;
            }
            target.default_value = Some(archive.into());
            effect.path_access = Some(crate::PathAccessKind::ContentOpen);
        }
        true
    });
}

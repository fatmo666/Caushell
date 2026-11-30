#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchiveInvocation {
    pub archive: String,
    pub directories: Vec<String>,
}

pub fn gnu_tar_extraction(argv: &[String]) -> Result<ArchiveInvocation, &'static str> {
    if argv.len() > 4096 || argv.iter().map(String::len).sum::<usize>() > 65_536 {
        return Err("archive option budget exceeded");
    }
    let argv = crate::option_environment::modern_tar_argv(argv)
        .ok_or("unsupported old-style archive options")?;
    let mut archive = None;
    let mut directories = Vec::new();
    let mut extracts = 0;
    let mut force_local = false;
    let mut index = 0;
    while index < argv.len() {
        let arg = &argv[index];
        if arg == "--" && index + 1 == argv.len() {
            break;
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
                ("force-local", None) => force_local = true,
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
        } else {
            return Err("archive member selection is unsupported");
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
    })
}
use crate::{
    BoundInvocation, CommandProfile, EffectKind, EffectTarget, ExecutionEnvironment,
    OptionEnvironmentSyntax, ProfileSourceKind,
};

pub(crate) const ARCHIVE_LOOKUP_ENVIRONMENT: &[&str] = &[
    "TAPE", "LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT",
];

/// Resolve only the archive operand omitted in the create forms. Explicit
/// operands, member inputs, external compression and all other effects have
/// already gone through normal binding and keep their own checks.
pub(crate) fn bind_default_archive_output(
    profile: &CommandProfile,
    environment: &ExecutionEnvironment<'_>,
    compiled_default: &str,
    bound: &mut BoundInvocation,
) {
    if profile.trust.source != ProfileSourceKind::BuiltIn
        || !profile.option_environment.as_ref().is_some_and(|options| {
            options.syntax == OptionEnvironmentSyntax::GnuTar
        })
        || !matches!(bound.form_id.as_str(), "create_default_archive" | "create_default_archive_old_style")
        || bound.operation_semantics_unresolved
        || !bound.residuals.is_empty()
        || ARCHIVE_LOOKUP_ENVIRONMENT[1..].iter().any(|name| {
            !matches!(environment.scalar(name), Ok(None | Some("")))
        })
    {
        return;
    }
    let Ok(tape) = environment.scalar("TAPE") else {
        return;
    };
    let archive = tape.unwrap_or(compiled_default);
    // Preserve the unresolved output for unsupported names and devices.
    // An empty TAPE is present and does not select the compiled fallback.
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

use caushell_profile::{
    BoundInvocation, CommandLookupDomain, ExecutionEnvironment, ProfileRegistry,
    mark_configuration_pending,
};
use caushell_types::PathNamespaceEffect;

use super::{ConfigurationFiles, append_write_path, decoded_task_arguments};
use crate::path::{join_shell_path, normalize_shell_path};

pub(super) fn resolve(
    registry: &ProfileRegistry,
    cwd: Option<&str>,
    environment: &ExecutionEnvironment<'_>,
    files: &mut ConfigurationFiles<'_>,
    bound: &mut BoundInvocation,
) {
    if bound.operation_semantics_unresolved {
        return;
    }
    match output_paths(registry, cwd, environment, files, bound) {
        Ok(paths) => {
            for path in paths {
                append_write_path(
                    bound,
                    Some(path),
                    Some(PathNamespaceEffect::RegularFileWrite),
                );
            }
        }
        Err(reason) => mark_configuration_pending(bound, reason),
    }
}

fn output_paths(
    registry: &ProfileRegistry,
    cwd: Option<&str>,
    environment: &ExecutionEnvironment<'_>,
    files: &mut ConfigurationFiles<'_>,
    bound: &BoundInvocation,
) -> Result<Vec<String>, &'static str> {
    const INPUT: &str = "Bison grammar input is unresolved";
    const OPTIONS: &str = "Bison output arguments are unresolved";
    let option = |slot| {
        decoded_task_arguments(bound, slot)
            .map(|mut values| values.pop())
            .ok_or(OPTIONS)
    };
    let modifier = |name| bound.applied_modifiers.iter().any(|id| id.as_str() == name);
    let grammar = option("grammar")?.filter(|path| path != "-").ok_or(INPUT)?;
    let grammar_path = if grammar.starts_with('/') {
        grammar.clone()
    } else {
        join_shell_path(cwd.ok_or(INPUT)?, &grammar)
    };
    let Some(file) = files.find(&grammar_path).map_err(|_| INPUT)? else {
        return Ok(Vec::new());
    };
    if !file.is_regular(files.view) {
        return Err(INPUT);
    }
    let declarations = file
        .with_text_limited(files.view, caushell_runner::MAX_SOURCE_FILE_BYTES, prologue)
        .ok_or(INPUT)??;
    let language = decoded_task_arguments(bound, "language")
        .ok_or(OPTIONS)?
        .into_iter()
        .next()
        .or(declarations.language);
    let custom_m4 = environment.scalar("M4").is_ok_and(|value| {
        value.filter(|value| !value.is_empty()).is_some_and(|value| {
            let absolute = value.starts_with('/').then(|| normalize_shell_path(value));
            registry
                .lookup_in_domain(
                    absolute.as_deref().unwrap_or(value),
                    true,
                    &CommandLookupDomain::External,
                )
                .normalized_command_name
                != "m4"
        })
    });
    let custom_data = environment
        .scalar("BISON_PKGDATADIR")
        .is_ok_and(|value| value.is_some_and(|value| !value.is_empty()));
    let skeleton = option("skeleton")?.or(declarations.skeleton);
    if skeleton.as_deref().is_some_and(|name| name != "yacc.c") || custom_m4 || custom_data {
        return Err("Bison uses a custom generator or skeleton");
    }
    if language.is_some_and(|language| !language.eq_ignore_ascii_case("c")) {
        return Err("Bison output naming is unresolved for this language");
    }

    let parser = declarations.parser.or(option("parser_output")?);
    let prefix = declarations.prefix.or(option("file_prefix")?);
    let yacc = modifier("yacc") || declarations.yacc;
    let (parser, default_header, report_stem) = match parser {
        Some(parser) => {
            let (stem, extension) = split_extension(&parser);
            let header_extension = extension
                .map(|ext| ext.replace('c', "h").replace('C', "H"))
                .unwrap_or_else(|| ".h".into());
            let report_stem = if extension.is_some() && basename(stem).len() > ".tab".len() {
                stem.strip_suffix(".tab").unwrap_or(stem)
            } else {
                stem
            };
            let report = report_stem.to_owned();
            let header = format!("{stem}{header_extension}");
            (parser, header, report)
        }
        None => {
            let (stem, extension) = split_extension(basename(&grammar));
            let stem = prefix.unwrap_or_else(|| if yacc { "y".into() } else { stem.into() });
            let (source_extension, header_extension) = match extension {
                Some(ext) if !yacc && ext != ".y" => (
                    ext.replace('y', "c").replace('Y', "C"),
                    ext.replace('y', "h").replace('Y', "H"),
                ),
                _ => (".c".into(), ".h".into()),
            };
            (
                format!("{stem}.tab{source_extension}"),
                format!("{stem}.tab{header_extension}"),
                stem,
            )
        }
    };
    let header = declarations.header.or(option("header_output")?);
    let mut paths = vec![parser];
    if header.is_some()
        || declarations.generate_header
        || modifier("header_default")
        || modifier("header_file")
    {
        paths.push(header.unwrap_or(default_header));
    }
    if declarations.verbose || modifier("verbose_report") {
        paths.push(option("report_output")?.unwrap_or_else(|| format!("{report_stem}.output")));
    }
    paths.sort();
    paths.dedup();
    Ok(paths)
}

fn basename(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

fn split_extension(path: &str) -> (&str, Option<&str>) {
    let name = basename(path);
    name.rfind('.').map_or((path, None), |offset| {
        let (stem, extension) = path.split_at(path.len() - name.len() + offset);
        (stem, Some(extension))
    })
}

#[derive(Default)]
struct Declarations {
    parser: Option<String>,
    header: Option<String>,
    prefix: Option<String>,
    language: Option<String>,
    generate_header: bool,
    verbose: bool,
    yacc: bool,
    skeleton: Option<String>,
}

const DECLARATIONS: &str = "Bison grammar output declarations are unresolved";

fn prologue(mut text: &str) -> Result<Declarations, &'static str> {
    let mut result = Declarations::default();
    while !text.is_empty() {
        text = skip_trivia(text, false)?;
        text = match text.as_bytes() {
            [] | [b'%', b'%', ..] => return Ok(result),
            [b'%', b'{', ..] => skip_code(&text[2..], true)?,
            [b'{', ..] => skip_code(&text[1..], false)?,
            [b'"' | b'\'', ..] => quoted(text)?.1,
            [b'<', ..] => {
                let mut depth = 1;
                let mut rest = &text[1..];
                while depth != 0 {
                    let index = rest.find(['<', '>']).ok_or(DECLARATIONS)?;
                    if rest.as_bytes()[index] == b'<' {
                        depth += 1;
                    } else if !rest[..index].ends_with('-') {
                        depth -= 1;
                    }
                    rest = &rest[index + 1..];
                }
                rest
            }
            [b'%', ..] => {
                let end = text[1..]
                    .find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')))
                    .map_or(text.len(), |index| index + 1);
                let (directive, rest) = text.split_at(end);
                match directive {
                    "%output" | "%file-prefix" | "%file_prefix" | "%language" | "%skeleton" => {
                        let rest = skip_trivia(rest, false)?;
                        let rest = rest.strip_prefix('=').unwrap_or(rest);
                        let (value, after) = declaration_value(skip_trivia(rest, false)?)?;
                        match directive {
                            "%output" => result.parser = Some(value),
                            "%language" => {
                                result.language.get_or_insert(value);
                            }
                            "%skeleton" => {
                                result.skeleton.get_or_insert(value);
                            }
                            _ => {
                                result.prefix.get_or_insert(value);
                            }
                        }
                        after
                    }
                    "%header" | "%defines" => {
                        result.generate_header = true;
                        let rest = skip_trivia(rest, false)?;
                        if rest.starts_with('"') {
                            let (name, after) = declaration_value(rest)?;
                            result.header = Some(name);
                            after
                        } else {
                            rest
                        }
                    }
                    "%fixed-output-files"
                    | "%fixed_output_files"
                    | "%fixed-output_files"
                    | "%fixed_output-files" => {
                        result.parser = Some("y.tab.c".into());
                        rest
                    }
                    "%verbose" => {
                        result.verbose = true;
                        rest
                    }
                    "%yacc" => {
                        result.yacc = true;
                        rest
                    }
                    _ => rest,
                }
            }
            _ => &text[text.chars().next().ok_or(DECLARATIONS)?.len_utf8()..],
        };
    }
    Ok(result)
}

fn declaration_value(text: &str) -> Result<(String, &str), &'static str> {
    if !text.starts_with('"') {
        return Err(DECLARATIONS);
    }
    let (value, rest) = quoted(text)?;
    let mut decoded = String::with_capacity(value.len());
    let mut chars = value.chars();
    while let Some(ch) = chars.next() {
        match ch {
            '\\' => match chars.next() {
                Some(escaped @ ('\\' | '"' | '\'' | '?')) => decoded.push(escaped),
                _ => return Err(DECLARATIONS),
            },
            '\0' => return Err(DECLARATIONS),
            ch => decoded.push(ch),
        }
    }
    Ok((decoded, rest))
}

fn quoted(text: &str) -> Result<(&str, &str), &'static str> {
    let quote = text.as_bytes()[0];
    let mut escape = false;
    for (index, &byte) in text.as_bytes().iter().enumerate().skip(1) {
        if escape {
            escape = false;
        } else if byte == quote {
            return Ok((&text[1..index], &text[index + 1..]));
        } else if byte == b'\\' {
            escape = true;
        }
    }
    Err(DECLARATIONS)
}

fn skip_trivia(mut text: &str, code: bool) -> Result<&str, &'static str> {
    loop {
        text = text.trim_start_matches(|c: char| c.is_ascii_whitespace() || (!code && c == ','));
        let Some(slash) = text.strip_prefix('/') else {
            return Ok(text);
        };
        let after = if code { skip_splices(slash) } else { slash };
        if let Some(mut body) = after.strip_prefix('*') {
            loop {
                let (_, rest) = body.split_once('*').ok_or(DECLARATIONS)?;
                let end = if code { skip_splices(rest) } else { rest };
                if let Some(rest) = end.strip_prefix('/') {
                    text = rest;
                    break;
                }
                body = rest;
            }
        } else if let Some(mut body) = after.strip_prefix('/') {
            loop {
                let Some((line, rest)) = body.split_once('\n') else {
                    return Ok("");
                };
                if !code
                    || !line
                        .trim_end_matches([' ', '\t', '\r', '\x0b', '\x0c'])
                        .ends_with('\\')
                {
                    text = rest;
                    break;
                }
                body = rest;
            }
        } else {
            return Ok(text);
        }
    }
}

fn skip_splices(mut text: &str) -> &str {
    while let Some(rest) = text.strip_prefix('\\') {
        let rest = rest.trim_start_matches([' ', '\t', '\x0b', '\x0c']);
        match rest
            .strip_prefix("\r\n")
            .or_else(|| rest.strip_prefix('\n'))
        {
            Some(rest) => text = rest,
            None => break,
        }
    }
    text
}

fn skip_code(mut text: &str, prologue: bool) -> Result<&str, &'static str> {
    let mut depth = 1;
    loop {
        text = skip_trivia(text, true)?;
        if prologue && let Some(rest) = text.strip_prefix("%}") {
            return Ok(rest);
        }
        let Some(ch) = text.chars().next() else {
            return Err(DECLARATIONS);
        };
        if matches!(ch, '\'' | '"') {
            text = quoted(text)?.1;
            continue;
        }
        text = &text[ch.len_utf8()..];
        if !prologue {
            match ch {
                '{' => depth += 1,
                '}' => {
                    depth -= 1;
                    if depth == 0 {
                        return Ok(text);
                    }
                }
                '<' => match skip_splices(text).as_bytes() {
                    [b'<', ..] => text = &skip_splices(text)[1..],
                    [b'%', ..] => {
                        depth += 1;
                        text = &skip_splices(text)[1..];
                    }
                    _ => {}
                },
                '%' => {
                    if let Some(rest) = skip_splices(text).strip_prefix('>') {
                        depth -= 1;
                        if depth == 0 {
                            return Ok(rest);
                        }
                        text = rest;
                    }
                }
                _ => {}
            }
        }
    }
}

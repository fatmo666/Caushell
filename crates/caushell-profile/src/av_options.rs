//! FFmpeg's quoted and escaped option values.

pub(crate) fn token(input: &mut &str, delimiters: &str) -> String {
    let text = input.trim_start_matches(option_space);
    let mut length = 0;
    let mut chars = text.chars().peekable();
    let mut output = String::new();
    let mut retained = 0;
    while let Some(c) = chars.next_if(|c| !delimiters.contains(*c)) {
        length += c.len_utf8();
        match c {
            '\\' => {
                let escaped = chars.next();
                length += escaped.map_or(0, char::len_utf8);
                output.push(escaped.unwrap_or(c));
                retained = output.len();
            }
            '\'' => {
                for quoted in chars.by_ref() {
                    length += quoted.len_utf8();
                    if quoted == '\'' {
                        retained = output.len();
                        break;
                    }
                    output.push(quoted);
                }
            }
            _ => output.push(c),
        }
    }
    output.truncate(retained.max(output.trim_end_matches(option_space).len()));
    *input = &text[length..];
    output
}

fn option_space(c: char) -> bool {
    matches!(c, ' ' | '\n' | '\t' | '\r')
}

pub(crate) fn option_key<'a>(input: &mut &'a str) -> Option<&'a str> {
    let text = input.trim_start_matches(option_space);
    let length = text
        .bytes()
        .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.'))
        .count();
    if length == 0 {
        return None;
    }
    *input = text[length..]
        .trim_start_matches(option_space)
        .strip_prefix('=')?;
    Some(&text[..length])
}

pub(crate) fn report_filename(mut options: &str, program: &str) -> Option<String> {
    let mut template = None;
    while let Some(key) = option_key(&mut options) {
        let value = token(&mut options, ":");
        if key == "file" {
            template = Some(value);
        }
        options = options.strip_prefix(':').unwrap_or(options);
    }
    let template = template?;
    let mut chars = template.chars();
    let mut filename = String::new();
    while let Some(c) = chars.next() {
        if c == '%' {
            match chars.next() {
                Some('%') => filename.push('%'),
                Some('p') => filename.push_str(program),
                Some('t') => return None,
                _ => {}
            }
        } else {
            filename.push(c);
        }
    }
    Some(filename)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn report_filename_uses_the_final_native_file_option() {
        assert_eq!(
            report_filename("file=probe.log:level=32", "ffprobe").as_deref(),
            Some("probe.log")
        );
        assert_eq!(
            report_filename(r"file=old.log:file=logs/%p\:detail%%.log", "ffprobe").as_deref(),
            Some("logs/ffprobe:detail%.log")
        );
        assert_eq!(
            report_filename("file='with spaces .log':level=24", "ffprobe").as_deref(),
            Some("with spaces .log")
        );
        assert_eq!(report_filename("file=%t.log", "ffprobe"), None);
    }
}

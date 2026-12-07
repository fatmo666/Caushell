//! Bounded FFmpeg filter grammar for operators with no external I/O or code load.
//! This validates the whole graph; it is not an AVExpr evaluator. Unknown filters,
//! option-file syntax, labels, multi-input graphs and incomplete quoting stay opaque.
pub(crate) fn data_only(text: &str) -> bool {
    if text.is_empty() || text.len() > 8192 || text.contains('\0') {
        return false;
    }
    let mut quoted = false;
    let mut escaped = false;
    let mut start = 0;
    let mut count = 0;
    for (i, c) in text.char_indices() {
        if quoted {
            if c == '\'' {
                quoted = false;
            }
            continue;
        }
        if escaped {
            escaped = false;
            continue;
        }
        match c {
            '\\' => escaped = true,
            '\'' => quoted = true,
            ';' | '[' | ']' => return false,
            ',' => {
                if !operator(&text[start..i]) {
                    return false;
                }
                count += 1;
                if count >= 64 {
                    return false;
                }
                start = i + 1;
            }
            _ => {}
        }
    }
    !quoted && !escaped && operator(&text[start..])
}
fn operator(part: &str) -> bool {
    let (name, mut raw_options) = part.trim().split_once('=').unwrap_or((part.trim(), ""));
    let name = name.trim();
    // No decoding of an operator spelling: escaped names remain unknown.
    let mut pieces = name.split('@');
    let op = pieces.next().unwrap_or("");
    if let Some(id) = pieces.next() {
        if id.is_empty() || !id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
            return false;
        }
    }
    if pieces.next().is_some() {
        return false;
    }
    matches!(
        op,
        "select"
            | "scale"
            | "crop"
            | "pad"
            | "fps"
            | "format"
            | "setpts"
            | "settb"
            | "trim"
            | "transpose"
            | "hflip"
            | "vflip"
            | "setsar"
            | "setdar"
            | "null"
            | "eq"
            | "negate"
            | "reverse"
            | "unsharp"
    ) && {
        // The graph parser unquotes the option string before parsing the
        // individual value assignments. Only slash-prefixed keys load files.
        let options = crate::av_options::token(&mut raw_options, "");
        let mut rest = options.as_str();
        while !rest.is_empty() {
            if crate::av_options::option_key(&mut rest).is_some_and(|key| key.starts_with('/')) {
                return false;
            }
            crate::av_options::token(&mut rest, ":");
            rest = rest.strip_prefix(':').unwrap_or(rest);
        }
        true
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn whole_graph_and_quoting_are_bounded() {
        assert!(data_only(&vec!["hflip"; 64].join(",")));
        assert!(!data_only(&vec!["hflip"; 65].join(",")));
        for graph in [
            "select='not(mod(n,17))'",
            "scale=320:240,crop=100:80",
            "fps=2,format=gray",
            "fps=1/20,setsar=4/3",
            "select='n/2'",
            "scale=w=iw/2:h=ih/2",
            "select=eq(n\\,7)",
            "hflip@horizontal,vflip",
        ] {
            assert!(data_only(graph), "{graph}");
        }
        for graph in [
            "movie=/etc/passwd",
            "scale=2:2,movie=secret",
            "select='bad\\',movie=secret",
            "select=/expr=options.txt",
            "scale='w=2:/h=height.txt'",
            "scale=w=2:\\/h=height.txt",
            "scale=2:2;amovie=file",
            "[0:v]scale=2:2[out]",
            "select='unfinished",
            "scale=2:2,",
            "drawtext=textfile=x",
            "frei0r=x",
            "s\\cale=2:2",
        ] {
            assert!(!data_only(graph), "{graph}");
        }
    }
}

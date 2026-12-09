pub(crate) fn ruby_shell_words(text: &str) -> Result<Vec<String>, &'static str> {
    if text.contains('\0') {
        return Err("options contain NUL");
    }
    let mut words = Vec::new();
    let mut chars = text.chars();
    let mut word = String::new();
    let mut started = false;
    let mut quote = None;
    while let Some(ch) = chars.next() {
        match (quote, ch) {
            (None, ch) if ch.is_ascii_whitespace() || ch == '\u{b}' => {
                if std::mem::take(&mut started) {
                    words.push(std::mem::take(&mut word));
                }
                continue;
            }
            (None, '\'' | '"') => quote = Some(ch),
            (Some(close), ch) if close == ch => quote = None,
            (None | Some('"'), '\\') => {
                let next = chars.next().ok_or("unfinished escape")?;
                if quote.is_some() && !matches!(next, '$' | '\u{60}' | '"' | '\\' | '\n') {
                    word.push('\\');
                }
                word.push(next);
            }
            _ => word.push(ch),
        }
        started = true;
    }
    if quote.is_some() {
        return Err("unclosed quote");
    }
    if started {
        words.push(word);
    }
    Ok(words)
}

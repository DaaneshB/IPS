//! Small pieces of Python formatting the sensor's messages depend on, so an
//! error or log line from ipsd reads exactly like the Python sensor's.

/// `repr()` of a `str`, for the characters config values realistically hold.
pub fn repr(s: &str) -> String {
    let quote = if s.contains('\'') && !s.contains('"') {
        '"'
    } else {
        '\''
    };
    let mut out = String::new();
    out.push(quote);
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c == quote => {
                out.push('\\');
                out.push(c);
            }
            c if (c as u32) < 0x20 || c as u32 == 0x7f => {
                out.push_str(&format!("\\x{:02x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push(quote);
    out
}

/// `repr()` of a tuple of strings, e.g. `('block', 'alert')`.
pub fn repr_tuple(items: &[&str]) -> String {
    let inner: Vec<String> = items.iter().map(|s| repr(s)).collect();
    format!("({})", inner.join(", "))
}

/// Python's `int(str)` for the inputs a config value can hold: surrounding
/// whitespace allowed, a sign, ASCII digits, single underscores between
/// digits.
pub fn parse_int(raw: &str) -> Option<i64> {
    let t = raw.trim();
    let cleaned = strip_underscores(t)?;
    cleaned.parse::<i64>().ok()
}

/// Python's `float(str)`: as above plus a fraction, exponent, inf and nan.
pub fn parse_float(raw: &str) -> Option<f64> {
    let t = raw.trim();
    let cleaned = strip_underscores(t)?;
    cleaned.parse::<f64>().ok()
}

fn strip_underscores(t: &str) -> Option<String> {
    if !t.contains('_') {
        return Some(t.to_string());
    }
    let chars: Vec<char> = t.chars().collect();
    for (i, c) in chars.iter().enumerate() {
        if *c == '_' {
            let before = i > 0 && chars[i - 1].is_ascii_digit();
            let after = i + 1 < chars.len() && chars[i + 1].is_ascii_digit();
            if !(before && after) {
                return None;
            }
        }
    }
    Some(t.replace('_', ""))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repr_matches_python() {
        assert_eq!(repr("abc"), "'abc'");
        assert_eq!(repr("it's"), "\"it's\"");
        assert_eq!(repr_tuple(&["block", "alert"]), "('block', 'alert')");
    }

    #[test]
    fn ints_like_python() {
        assert_eq!(parse_int(" 5 "), Some(5));
        assert_eq!(parse_int("1_000"), Some(1000));
        assert_eq!(parse_int("+7"), Some(7));
        assert_eq!(parse_int("1__0"), None);
        assert_eq!(parse_int("_1"), None);
        assert_eq!(parse_int("5.0"), None);
    }
}

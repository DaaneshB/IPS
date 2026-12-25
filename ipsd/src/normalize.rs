//! Payload normalisation: percent-decode once (with `+` as space) and search the raw and decoded forms joined
//! by a newline. Once, never recursively -- `%2525` must not become `%`,
//! or the matcher inspects a string the client never sent.
//!
//! Case folding ([`fold`]) is separate and comes after.

use percent_encoding::percent_decode_str;

/// The searchable form: the text itself, or `text + "\n" + decoded` when
/// decoding changes it.
pub fn normalize_payload(text: &str) -> String {
    if text.is_empty() || (!text.contains('%') && !text.contains('+')) {
        return text.to_string();
    }
    let decoded = unquoted(text);
    if decoded == text {
        return text.to_string();
    }
    format!("{text}\n{decoded}")
}

/// Percent escapes become bytes, read as UTF-8; what is not valid becomes
/// U+FFFD.
pub fn unquoted(text: &str) -> String {
    let plus = text.replace('+', " ");
    percent_decode_str(&plus).decode_utf8_lossy().into_owned()
}

/// Unicode full case folding. More than lower case: a long s is an s, so
/// "union ſelect" does not slip through.
pub fn fold(text: &str) -> String {
    // ASCII folds to lower case and to nothing else, so only the runs that
    // are not ASCII go through the Unicode table.
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while !rest.is_empty() {
        let n = rest
            .bytes()
            .position(|b| !b.is_ascii())
            .unwrap_or(rest.len());
        out.extend(rest[..n].chars().map(|c| c.to_ascii_lowercase()));
        rest = &rest[n..];
        let n = rest
            .bytes()
            .position(|b| b.is_ascii())
            .unwrap_or(rest.len());
        out.push_str(&caseless::default_case_fold_str(&rest[..n]));
        rest = &rest[n..];
    }
    out
}

/// Bytes off the wire to text. Invalid UTF-8 sequences are dropped,
/// not replaced -- which matters, because dropping a byte can join the two
/// halves of a keyword ("uni\xffon" reads as "union").
pub fn decode_ignore(mut bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    loop {
        match std::str::from_utf8(bytes) {
            Ok(rest) => {
                out.push_str(rest);
                return out;
            }
            Err(err) => {
                let (valid, after) = bytes.split_at(err.valid_up_to());
                // SAFETY-free: `valid` is valid UTF-8 by construction.
                out.push_str(std::str::from_utf8(valid).unwrap_or_default());
                let skip = err.error_len().unwrap_or(after.len());
                bytes = &after[skip..];
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unchanged_without_escapes() {
        assert_eq!(normalize_payload("GET / HTTP/1.1"), "GET / HTTP/1.1");
    }

    #[test]
    fn keeps_raw_and_decoded() {
        assert_eq!(normalize_payload("a%20b"), "a%20b\na b");
        assert_eq!(normalize_payload("a+b"), "a+b\na b");
    }

    #[test]
    fn decodes_once() {
        assert_eq!(normalize_payload("%2525"), "%2525\n%25");
    }

    #[test]
    fn invalid_utf8_escape_is_replaced() {
        assert_eq!(normalize_payload("%ff"), "%ff\n\u{fffd}");
    }

    #[test]
    fn folding_is_full_case_folding() {
        assert_eq!(fold("UNION \u{17f}ELECT \u{df}"), "union select ss");
    }

    #[test]
    fn invalid_bytes_are_dropped_not_replaced() {
        assert_eq!(decode_ignore(b"uni\xffon"), "union");
        assert_eq!(decode_ignore(b"ok\xe2\x82"), "ok");
    }
}

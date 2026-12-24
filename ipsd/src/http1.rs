//! The bodies of chunked HTTP/1 requests, without the chunk sizes between
//! the pieces. The rest of a request reads the same on the wire as it does
//! to a server, so it needs no parsing: `inspect` searches it as it is.
//!
//! Forgiving on purpose, and holding one line at most. A stream that is not
//! HTTP is read as header lines for ever, which costs nothing and finds
//! nothing.

/// How much of a line is kept: the start and the end of a longer one. Each
/// run of spaces counts as one, and the zeros in front of a chunk size do not
/// count, so that padding does not use it up.
const LINE_MAX: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Head,
    /// This many bytes with a Content-Length.
    Body(u64),
    ChunkSize,
    Chunk(u64),
    Trailer,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Header {
    Encoding,
    Length,
    Other,
}

pub struct Chunked {
    state: State,
    line: Vec<u8>,
    /// The header that a folded line goes on with.
    header: Header,
    chunked: bool,
    length: u64,
}

impl Default for Chunked {
    fn default() -> Self {
        Chunked {
            state: State::Head,
            line: Vec::new(),
            header: Header::Other,
            chunked: false,
            length: 0,
        }
    }
}

impl Chunked {
    pub fn held(&self) -> usize {
        self.line.capacity()
    }

    /// Append to `out` what `data` holds of chunked bodies, and to `cuts` where
    /// in `out` each chunk begins. An empty line ends each body, so that two
    /// of them never read as one.
    pub fn push(&mut self, mut data: &[u8], out: &mut Vec<u8>, cuts: &mut Vec<usize>) {
        while !data.is_empty() {
            match self.state {
                State::Body(left) => {
                    let n = left.min(data.len() as u64);
                    data = &data[n as usize..];
                    self.state = match left - n {
                        0 => State::Head,
                        more => State::Body(more),
                    };
                }
                State::Chunk(left) => {
                    let n = left.min(data.len() as u64);
                    cuts.push(out.len());
                    out.extend_from_slice(&data[..n as usize]);
                    data = &data[n as usize..];
                    self.state = match left - n {
                        0 => State::ChunkSize,
                        more => State::Chunk(more),
                    };
                }
                State::Head | State::ChunkSize | State::Trailer => {
                    let end = data.iter().position(|&c| c == b'\n');
                    let part = &data[..end.unwrap_or(data.len())];
                    self.keep(part);
                    let Some(end) = end else { return };
                    data = &data[end + 1..];
                    let mut line = std::mem::take(&mut self.line);
                    let goes_on = line.starts_with(b" ") || line.starts_with(b"\t");
                    self.end_of_line(String::from_utf8_lossy(&line).trim(), goes_on, out);
                    line.clear();
                    self.line = line;
                }
            }
        }
    }

    fn keep(&mut self, part: &[u8]) {
        for &c in part {
            let padding = match c {
                // One in front of a header line stays: it says that the one
                // before goes on.
                b' ' | b'\t' => match self.line.last() {
                    Some(l) => matches!(l, b' ' | b'\t'),
                    None => self.state == State::ChunkSize,
                },
                b'0' => self.state == State::ChunkSize && self.line == b"0",
                _ => false,
            };
            if !padding {
                if self.line.len() == LINE_MAX {
                    self.line.remove(LINE_MAX / 2);
                }
                self.line.push(c);
            }
        }
    }

    fn value(&mut self, value: &str) {
        match self.header {
            Header::Encoding => self.chunked |= value.to_ascii_lowercase().contains("chunked"),
            Header::Length => self.length = value.trim().parse().unwrap_or(self.length),
            Header::Other => {}
        }
    }

    fn end_of_line(&mut self, line: &str, goes_on: bool, out: &mut Vec<u8>) {
        match self.state {
            State::Head if line.is_empty() && !goes_on => {
                self.state = match (self.chunked, self.length) {
                    (true, _) => State::ChunkSize,
                    (false, 0) => State::Head,
                    (false, n) => State::Body(n),
                };
                (self.chunked, self.length) = (false, 0);
            }
            State::Head if goes_on => self.value(line),
            State::Head => {
                self.header = Header::Other;
                let Some((name, value)) = line.split_once(':') else {
                    return;
                };
                let name = name.trim();
                if name.eq_ignore_ascii_case("transfer-encoding") {
                    self.header = Header::Encoding;
                } else if name.eq_ignore_ascii_case("content-length") {
                    self.header = Header::Length;
                }
                self.value(value);
            }
            // The line end behind a chunk's bytes.
            State::ChunkSize if line.is_empty() => {}
            State::ChunkSize => {
                let size = line.split(';').next().unwrap_or_default().trim();
                self.state = match u64::from_str_radix(size, 16) {
                    Ok(0) => State::Trailer,
                    Ok(n) => State::Chunk(n),
                    Err(_) => State::Head,
                };
                if self.state == State::Head || self.state == State::Trailer {
                    out.extend_from_slice(b"\r\n\r\n");
                }
            }
            State::Trailer if line.is_empty() && !goes_on => self.state = State::Head,
            State::Trailer | State::Body(_) | State::Chunk(_) => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TWO: &[u8] = b"POST /a HTTP/1.1\r\nContent-Length: 40\r\n\r\n\
        Transfer-Encoding: chunked\r\n\r\n5\r\nwrong\r\n\r\n\
        POST /b HTTP/1.1\r\nHost: a\r\ntransfer-encoding : gzip, Chunked\r\n\r\n\
        3;x=y\r\nuni\r\n6\r\non sel\r\n3\r\nect\r\n0\r\nT: 1\r\n\r\n\
        GET / HTTP/1.1\r\n\r\n";

    #[test]
    fn a_chunked_body_comes_out_whole_wherever_it_is_cut() {
        let whole = {
            let mut out = Vec::new();
            Chunked::default().push(TWO, &mut out, &mut vec![]);
            out
        };
        assert_eq!(whole, b"union select\r\n\r\n");
        for k in 0..TWO.len() {
            let (mut c, mut out) = (Chunked::default(), Vec::new());
            c.push(&TWO[..k], &mut out, &mut vec![]);
            c.push(&TWO[k..], &mut out, &mut vec![]);
            assert_eq!(out, whole, "cut at {k}");
        }
    }

    #[test]
    fn padding_hides_nothing() {
        let (spaces, zeros) = (" ".repeat(300), "0".repeat(300));
        let r = format!("Transfer-Encoding:{spaces}chunked\r\n\r\n{zeros}5{spaces};x\r\nhello\r\n");
        let (mut out, mut cuts) = (Vec::new(), Vec::new());
        Chunked::default().push(r.as_bytes(), &mut out, &mut cuts);
        assert_eq!((out, cuts), (b"hello".to_vec(), vec![0]));
        for value in [
            &("identity,".repeat(40) + "chunked"),
            "\r\n chunked",
            "gzip,\r\n\tx,\r\n Chunked",
        ] {
            let r = format!("Transfer-Encoding: {value}\r\nA: b\r\n\r\n5\r\nhello\r\n");
            let mut out = Vec::new();
            Chunked::default().push(r.as_bytes(), &mut out, &mut vec![]);
            assert_eq!(out, b"hello", "{value}");
        }
        let folds = "Transfer-Encoding: chunked\r\nA: b\r\n \r\nC: d\r\n\r\n5\r\nhello\r\n0\r\n\
             A: b\r\n \r\nContent-Length: 999\r\n\r\n\
             POST / HTTP/1.1\r\nContent-Length:\r\n 32\r\n\r\nTransfer-Encoding: chunked\r\n\r\nff\
             POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n 0005;xx\r\nagain\r\n";
        let folds = folds.replace(" 0005;xx", &format!(" {zeros}5;{}", "x".repeat(300)));
        let mut out = Vec::new();
        Chunked::default().push(folds.as_bytes(), &mut out, &mut vec![]);
        assert_eq!(out, b"hello\r\n\r\nagain", "blank folds, folded length");
        let r = "Transfer-Encoding: gzip\r\nA: b\r\n chunked\r\n\r\n5\r\nhello\r\n";
        let mut out = Vec::new();
        Chunked::default().push(r.as_bytes(), &mut out, &mut vec![]);
        assert!(out.is_empty(), "another header");
    }

    #[test]
    fn a_long_line_is_not_kept_and_nonsense_is_not_a_body() {
        let (mut c, mut out) = (Chunked::default(), Vec::new());
        c.push(&[b'a'; 100_000], &mut out, &mut vec![]);
        assert!(c.held() <= 2 * LINE_MAX);
        c.push(
            b"\nTransfer-Encoding: chunked\n\nzz\nhello\n",
            &mut out,
            &mut vec![],
        );
        c.push(
            b"\xff\xfe\n\nffffffffffffffffffff\nhello",
            &mut out,
            &mut vec![],
        );
        assert_eq!(out, b"\r\n\r\n");
    }
}

//! HTTP/1.x requests: a parser for the request line and headers, and
//! [`RequestReader`], which collects requests that a single segment does not
//! show whole.

use serde::Serialize;

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct HttpRequest {
    pub method: String,
    pub uri: String,
    pub version: String,
    pub host: Option<String>,
    pub user_agent: Option<String>,
    pub headers: Vec<(String, String)>,
}

impl HttpRequest {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }
}

const METHODS: [&str; 9] = ["GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH", "CONNECT", "TRACE"];

/// Cheap check used before attempting a full parse.
pub fn looks_like_request(payload: &[u8]) -> bool {
    METHODS.iter().any(|m| payload.len() > m.len() && payload.starts_with(m.as_bytes()) && payload[m.len()] == b' ')
}

pub fn parse(payload: &[u8]) -> Option<HttpRequest> {
    if !looks_like_request(payload) {
        return None;
    }
    let head = String::from_utf8_lossy(&payload[..head_end(payload, 0).unwrap_or(payload.len())]);
    // Most servers accept a bare \n as the end of a line.
    let mut lines = head.split('\n').map(|l| l.strip_suffix('\r').unwrap_or(l));
    let request_line = lines.next()?;
    let mut parts = request_line.splitn(3, ' ');
    let method = parts.next()?.to_string();
    let uri = parts.next()?.to_string();
    let version = parts.next().unwrap_or("").to_string();
    if !version.is_empty() && !version.starts_with("HTTP/") {
        return None;
    }
    let mut headers = Vec::new();
    for line in lines.take(100) {
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    let find = |n: &str| headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(n)).map(|(_, v)| v.clone());
    Some(HttpRequest { host: find("host"), user_agent: find("user-agent"), method, uri, version, headers })
}

/// Where the blank line after the headers ends, looking from `from` on.
fn head_end(data: &[u8], from: usize) -> Option<usize> {
    let mut pos = from;
    loop {
        pos += data.get(pos..)?.iter().position(|&b| b == b'\n')? + 1;
        match data[pos..] {
            [b'\n', ..] => return Some(pos + 1),
            [b'\r', b'\n', ..] => return Some(pos + 2),
            _ => {}
        }
    }
}

/// Whether a request may start with `data`, which can be as short as a byte.
fn could_start(data: &[u8]) -> bool {
    looks_like_request(data) || METHODS.iter().any(|m| m.as_bytes().starts_with(data))
}

// ------------------------------------------------- requests over segments

/// Longest request line and headers collected.
const MAX_HEAD: usize = 16 * 1024;
/// Bytes of a body collected.
const MAX_BODY: usize = 8 * 1024;

/// A request that no single segment showed whole.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Request {
    /// Request line, headers and the start of the body (without the framing
    /// of a chunked one).
    pub data: Vec<u8>,
    /// Lengths of the beginnings of `data` that were inspected before: the
    /// segment it began in, and an earlier report of the same request.
    pub seen: [usize; 2],
    /// The segment it began in, if that showed the body in chunks: `data` has
    /// them put together, so it may match where the segment did not.
    pub raw: Vec<u8>,
    /// The segment that completed this resent earlier bytes, so it may have
    /// shown the same request.
    pub resent: bool,
}

#[derive(Debug, Clone, Copy)]
enum Chunk {
    /// In the line that gives the size; true after its digits.
    Size(u64, bool),
    Data(u64),
    /// In the line end after the data.
    End,
    /// In the lines after the last chunk; true if this one is not empty.
    Trailer(bool),
}

#[derive(Debug, Clone, Copy, Default)]
enum State {
    /// Not in a request, nor just after one.
    #[default]
    Idle,
    Head,
    /// Body bytes still to come.
    Sized(u64),
    Chunked(Chunk),
}

/// Finds the requests in one direction of a TCP stream, given its segments in
/// order. Requests that one segment shows whole, from its first byte, are left
/// out: the parser sees those without help.
#[derive(Debug, Default)]
pub struct RequestReader {
    state: State,
    data: Vec<u8>,
    /// Length of the headers in `data`, once complete.
    head: usize,
    seen: [usize; 2],
    raw: Vec<u8>,
    resent: bool,
    /// Reported early, by [`finish`](Self::finish).
    finished: bool,
}

impl RequestReader {
    /// Memory in use.
    pub fn cost(&self) -> usize {
        self.data.capacity() + self.raw.capacity()
    }

    /// `whole` is false if the segment had earlier bytes, now cut off because
    /// they were sent before.
    pub fn segment(&mut self, segment: &[u8], whole: bool, out: &mut Vec<Request>) {
        if matches!(self.state, State::Idle) {
            if !could_start(segment) {
                return;
            }
            self.state = State::Head;
        }
        let mut rest = segment;
        // The current request began with the first byte of this segment.
        let mut from_start = false;
        self.resent = !whole;
        while !rest.is_empty() {
            match self.state {
                State::Idle => break,
                State::Head => {
                    if self.data.is_empty() {
                        // Servers skip blank lines before a request.
                        let blank = rest.iter().take_while(|b| matches!(b, b'\r' | b'\n')).count();
                        rest = &rest[blank..];
                        from_start = whole && rest.len() == segment.len();
                    }
                    rest = self.read_head(rest);
                    if from_start && matches!(self.state, State::Chunked(_)) {
                        self.raw = segment.to_vec();
                    }
                }
                State::Sized(left) => {
                    let n = usize::try_from(left).unwrap_or(usize::MAX).min(rest.len());
                    self.keep(&rest[..n]);
                    rest = &rest[n..];
                    self.state = State::Sized(left - n as u64);
                }
                State::Chunked(c) => rest = self.read_chunked(c, rest),
            }
            if matches!(self.state, State::Sized(0)) {
                if !from_start || !self.raw.is_empty() {
                    self.report(out);
                }
                self.reset(State::Head);
                from_start = false;
            }
        }
        if from_start && self.raw.is_empty() {
            self.seen[0] = self.data.len();
        }
        // The server may act on the headers before it has the body.
        let headers_are_new = self.head > 0 && self.seen.iter().all(|&n| n < self.head);
        if headers_are_new || self.data.len() >= self.head + MAX_BODY || matches!(self.state, State::Idle) {
            self.report(out);
        }
        if matches!(self.state, State::Idle) {
            self.reset(State::Idle);
        }
    }

    /// The sender says it is done: reports what there is, once per request.
    /// Nothing is forgotten, as the FIN may be forged.
    pub fn finish(&mut self, out: &mut Vec<Request>) {
        if !self.finished {
            self.report(out);
            self.finished = true;
        }
    }

    /// What follows was lost: reports what there is and starts afresh.
    pub fn lose_place(&mut self, out: &mut Vec<Request>) {
        self.report(out);
        self.reset(State::Idle);
    }

    fn reset(&mut self, state: State) {
        *self = RequestReader { state, ..Default::default() };
    }

    fn report(&mut self, out: &mut Vec<Request>) {
        if self.data.len() > self.seen[0].max(self.seen[1]) && looks_like_request(&self.data) {
            let (data, raw) = (self.data.clone(), self.raw.clone());
            out.push(Request { data, seen: self.seen, raw, resent: self.resent });
            self.seen[1] = self.data.len();
        }
    }

    /// Takes the part of `rest` that belongs to the headers.
    fn read_head<'a>(&mut self, rest: &'a [u8]) -> &'a [u8] {
        let had = self.data.len();
        self.data.extend_from_slice(&rest[..rest.len().min(MAX_HEAD - had)]);
        if had < 8 && !could_start(&self.data) {
            self.reset(State::Idle);
            return &[];
        }
        match head_end(&self.data, had.saturating_sub(3)) {
            Some(end) => {
                self.data.truncate(end);
                self.head = end;
                self.state = body_after(&self.data);
                &rest[end - had..]
            }
            None => {
                if self.data.len() == MAX_HEAD {
                    self.state = State::Idle; // reported by the caller
                }
                &[]
            }
        }
    }

    fn keep(&mut self, body: &[u8]) {
        let room = (self.head + MAX_BODY).saturating_sub(self.data.len());
        self.data.extend_from_slice(&body[..body.len().min(room)]);
    }

    fn read_chunked<'a>(&mut self, c: Chunk, rest: &'a [u8]) -> &'a [u8] {
        let mut used = 1;
        let next = match (c, rest[0]) {
            (Chunk::Data(left), _) => {
                used = usize::try_from(left).unwrap_or(usize::MAX).min(rest.len());
                self.keep(&rest[..used]);
                if left == used as u64 {
                    Chunk::End
                } else {
                    Chunk::Data(left - used as u64)
                }
            }
            (Chunk::End, b'\n') => Chunk::Size(0, false),
            (Chunk::End, _) => Chunk::End,
            (Chunk::Size(0, _), b'\n') => Chunk::Trailer(false),
            (Chunk::Size(n, _), b'\n') => Chunk::Data(n),
            (Chunk::Size(n, false), b) => match (b as char).to_digit(16) {
                Some(d) => Chunk::Size(n.saturating_mul(16).saturating_add(d.into()), false),
                None => Chunk::Size(n, true),
            },
            (Chunk::Size(n, true), _) => Chunk::Size(n, true),
            (Chunk::Trailer(false), b'\n') => {
                self.state = State::Sized(0);
                return &rest[1..];
            }
            (Chunk::Trailer(_), b'\n') => Chunk::Trailer(false),
            (Chunk::Trailer(line), b) => Chunk::Trailer(line || b != b'\r'),
        };
        self.state = State::Chunked(next);
        &rest[used..]
    }
}

/// How the body is framed. A request without either header has none.
fn body_after(head: &[u8]) -> State {
    let mut length = 0;
    for line in head.split(|&b| b == b'\n').skip(1) {
        let Some(colon) = line.iter().position(|&b| b == b':') else { continue };
        let (name, value) = (line[..colon].trim_ascii(), line[colon + 1..].trim_ascii());
        if name.eq_ignore_ascii_case(b"transfer-encoding") {
            if value.to_ascii_lowercase().ends_with(b"chunked") {
                return State::Chunked(Chunk::Size(0, false));
            }
        } else if name.eq_ignore_ascii_case(b"content-length") {
            length = std::str::from_utf8(value).ok().and_then(|v| v.parse().ok()).unwrap_or(0);
        }
    }
    State::Sized(length)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_request() {
        let r = parse(b"GET /index.php?id=1 HTTP/1.1\r\nHost: example.com\r\nUser-Agent: curl/8\r\nX-A: b\r\n\r\nbody")
            .unwrap();
        assert_eq!(r.method, "GET");
        assert_eq!(r.uri, "/index.php?id=1");
        assert_eq!(r.host.as_deref(), Some("example.com"));
        assert_eq!(r.user_agent.as_deref(), Some("curl/8"));
        assert_eq!(r.header("x-a"), Some("b"));
    }

    #[test]
    fn rejects_non_http() {
        assert!(parse(b"SSH-2.0-OpenSSH_9.6").is_none());
        assert!(parse(b"GETX / HTTP/1.1").is_none());
        assert!(parse(b"GET / FOO/1.1\r\n").is_none());
    }

    #[test]
    fn bare_newlines_end_lines() {
        let r = parse(b"GET /a HTTP/1.1\nHost: b\nX-Y: z\n\nbody: no").unwrap();
        assert_eq!((r.version.as_str(), r.host.as_deref(), r.headers.len()), ("HTTP/1.1", Some("b"), 2));
    }

    /// Feeds `stream` in pieces of `n` bytes; returns the last report of each
    /// request.
    fn read(stream: &[u8], n: usize) -> Vec<String> {
        let mut r = RequestReader::default();
        let mut got: Vec<String> = Vec::new();
        for piece in stream.chunks(n) {
            let mut out = Vec::new();
            r.segment(piece, true, &mut out);
            assert!(r.data.len() <= MAX_HEAD + MAX_BODY);
            for q in out {
                assert!(q.seen.iter().all(|&s| s < q.data.len()), "something new to see");
                let text = String::from_utf8(q.data).unwrap();
                if q.seen[1] > 0 {
                    assert_eq!(text[..q.seen[1]], got.pop().unwrap(), "continues the report before");
                }
                got.push(text);
            }
        }
        got
    }

    const A: &str = "GET /a HTTP/1.1\r\nHost: x\r\n\r\n";
    const B: &str = "POST /b HTTP/1.1\r\nContent-Length: 11\r\n\r\nGET / HTTP/";
    const C: &str = "POST /c HTTP/1.1\nTransfer-Encoding: gzip, chunked\nContent-Length: 3\n\n";
    const C_BODY: &str = "4;x=y\r\nq=;c\r\n00B\r\nat /etc/pas\r\n0\r\nT: r\r\n\r\n";

    #[test]
    fn requests_are_found_however_they_are_cut() {
        let stream = [A, B, "\r\n", C, C_BODY, A].concat();
        let want = [A, B, &[C, "q=;cat /etc/pas"].concat(), A];
        for n in 1..stream.len() {
            let got = read(stream.as_bytes(), n);
            // Those that a segment shows whole from its start are left out.
            let mut left = got.iter();
            let mut from = 0;
            for (w, raw) in want.iter().zip([A.len(), B.len(), 2 + C.len() + C_BODY.len(), A.len()]) {
                // Chunks are always put together.
                let whole = from % n == 0 && from / n == (from + raw - 1) / n && !w.contains("chunked");
                if !whole {
                    assert_eq!(left.next().map(String::as_str), Some(*w), "in pieces of {n}");
                }
                from += raw;
            }
            assert_eq!(left.next(), None, "in pieces of {n}");
        }
        assert_eq!(read(stream.as_bytes(), stream.len()).len(), 3, "pipelined in one segment");
    }

    #[test]
    fn headers_are_reported_before_a_body_that_never_comes() {
        let head = "POST /b HTTP/1.1\r\nContent-Length: 500\r\n\r\n";
        let mut r = RequestReader::default();
        let mut out = Vec::new();
        r.segment(&head.as_bytes()[..20], true, &mut out);
        assert!(out.is_empty());
        r.segment(&head.as_bytes()[20..], true, &mut out);
        assert_eq!(out.pop().unwrap(), Request { data: head.into(), seen: [20, 0], ..Default::default() });
        r.segment(b"partial", true, &mut out);
        assert!(out.is_empty());
        r.finish(&mut out);
        assert_eq!(
            out.pop().unwrap(),
            Request { data: [head, "partial"].concat().into(), seen: [20, head.len()], ..Default::default() }
        );
        r.segment(b" more", true, &mut out);
        r.finish(&mut out);
        assert!(out.is_empty(), "only once");
        r.lose_place(&mut out);
        assert!(out.pop().unwrap().data.ends_with(b"partial more"));
    }

    #[test]
    fn a_partly_resent_segment_was_not_seen_whole() {
        let mut out = Vec::new();
        RequestReader::default().segment(A.as_bytes(), false, &mut out);
        assert_eq!(out, [Request { data: A.into(), resent: true, ..Default::default() }]);
    }

    #[test]
    fn long_requests_are_cut_off() {
        let long = format!("GET /{} HTTP/1.1\r\n\r\n", "a".repeat(20_000));
        assert_eq!(read(long.as_bytes(), 1400), [&long[..MAX_HEAD]]);

        let head = "PUT /f HTTP/1.1\r\nContent-Length: 50000\r\n\r\n";
        let stream = [head, &"b".repeat(50_000), A].concat();
        let got = read(stream.as_bytes(), 1400);
        assert_eq!(got, [&stream[..head.len() + MAX_BODY], A], "and the next one is still found");
    }

    #[test]
    fn other_protocols_are_ignored() {
        for text in ["SSH-2.0-OpenSSH_9.6\r\n", "GETTING / started\r\n\r\n", "Go\r\n\r\n", "\r\n\r\n", "PRI * HTTP/2.0"]
        {
            for n in [1, 3, 100] {
                assert!(read(text.as_bytes(), n).is_empty(), "{text}");
            }
        }
        // A request can still begin with a later segment.
        assert_eq!(read(b"HELLO WGET /a HTTP/1.1\r\n\r\n", 7), ["GET /a HTTP/1.1\r\n\r\n"]);
    }

    #[test]
    fn truncated_headers_ok() {
        let r = parse(b"POST /login HTTP/1.1\r\nHost: a").unwrap();
        assert_eq!(r.host.as_deref(), Some("a"));
    }
}

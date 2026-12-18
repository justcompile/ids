//! HTTP/1.x request parser for the first segment of a request.
//!
//! The sensor does not reassemble TCP streams, so only what is in the packet
//! carrying the request line is inspected. That covers the request line and
//! headers for the vast majority of requests.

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
    let head_end = memfind(payload, b"\r\n\r\n").unwrap_or(payload.len());
    let head = String::from_utf8_lossy(&payload[..head_end]);
    let mut lines = head.split("\r\n");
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

fn memfind(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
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
    fn truncated_headers_ok() {
        let r = parse(b"POST /login HTTP/1.1\r\nHost: a").unwrap();
        assert_eq!(r.host.as_deref(), Some("a"));
    }
}

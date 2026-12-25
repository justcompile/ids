//! Snort-style content strings: literal text with `|hex bytes|` segments.

use anyhow::{bail, Context};
use memchr::memmem::Finder;

#[derive(Debug, Clone)]
pub struct Content {
    finder: Finder<'static>,
}

impl Content {
    /// Parses `GET |20|/admin` style content. `\|` and `\\` escape.
    pub fn parse(spec: &str, nocase: bool) -> anyhow::Result<Content> {
        let mut out = Vec::with_capacity(spec.len());
        let mut chars = spec.chars().peekable();
        let mut in_hex = false;
        let mut hex = String::new();
        while let Some(c) = chars.next() {
            match (in_hex, c) {
                (false, '\\') => match chars.next() {
                    Some(e @ ('|' | '\\')) => out.push(e as u8),
                    Some(other) => {
                        out.push(b'\\');
                        let mut buf = [0u8; 4];
                        out.extend_from_slice(other.encode_utf8(&mut buf).as_bytes());
                    }
                    None => out.push(b'\\'),
                },
                (false, '|') => in_hex = true,
                (false, c) => {
                    let mut buf = [0u8; 4];
                    out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
                }
                (true, '|') => {
                    for byte in hex.split_whitespace() {
                        if byte.len() % 2 != 0 {
                            bail!("content '{spec}': odd-length hex '{byte}'");
                        }
                        for i in (0..byte.len()).step_by(2) {
                            out.push(
                                u8::from_str_radix(&byte[i..i + 2], 16)
                                    .with_context(|| format!("content '{spec}': bad hex '{byte}'"))?,
                            );
                        }
                    }
                    hex.clear();
                    in_hex = false;
                }
                (true, c) => hex.push(c),
            }
        }
        if in_hex {
            bail!("content '{spec}': unterminated |hex| block");
        }
        if out.is_empty() {
            bail!("content must not be empty");
        }
        if nocase {
            out.make_ascii_lowercase();
        }
        Ok(Content { finder: Finder::new(&out).into_owned() })
    }

    pub fn find(&self, hay: &[u8]) -> bool {
        self.finder.find(hay).is_some()
    }

    /// Whether an occurrence begins before `at` and ends after it.
    pub fn find_across(&self, hay: &[u8], at: usize) -> bool {
        let reach = self.finder.needle().len() - 1;
        self.find(&hay[at.saturating_sub(reach)..hay.len().min(at + reach)])
    }

    #[cfg(test)]
    pub fn needle(&self) -> &[u8] {
        self.finder.needle()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_hex_and_escapes() {
        assert_eq!(Content::parse("A|0d 0a|B", false).unwrap().needle(), b"A\r\nB");
        assert_eq!(Content::parse("|deadBEEF|", false).unwrap().needle(), &[0xde, 0xad, 0xbe, 0xef]);
        assert_eq!(Content::parse(r"a\|b", false).unwrap().needle(), b"a|b");
        assert_eq!(Content::parse("MiXeD", true).unwrap().needle(), b"mixed");
        assert!(Content::parse("|0|", false).is_err());
        assert!(Content::parse("|zz|", false).is_err());
        assert!(Content::parse("|0d", false).is_err());
        assert!(Content::parse("", false).is_err());
    }

    #[test]
    fn finds() {
        let c = Content::parse("/bin/sh", false).unwrap();
        assert!(c.find(b"exec /bin/sh -i"));
        assert!(!c.find(b"/bin/bash"));
    }
}

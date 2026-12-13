use std::fmt;

pub const LARGEST_RESPONSE_HEAD: usize = 16 * 1024;
pub const MOST_RESPONSE_HEADERS: usize = 64;

const HEAD_END: &str = "\r\n\r\n";

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ResponseHead {
    pub(crate) status: u16,
    headers: Vec<(String, String)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HeadRefused {
    TooLarge { largest: usize },
    TooManyHeaders { most: usize },
    StatusLineNotUnderstood,
    HeaderNotUnderstood,
    InterimStatus { status: u16 },
}

impl fmt::Display for HeadRefused {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge { largest } => {
                write!(
                    formatter,
                    "the response head is larger than {largest} bytes"
                )
            }
            Self::TooManyHeaders { most } => {
                write!(formatter, "the response carries more than {most} headers")
            }
            Self::StatusLineNotUnderstood => {
                write!(formatter, "the response's status line is not HTTP/1")
            }
            Self::HeaderNotUnderstood => {
                write!(formatter, "a response header is not a name and a value")
            }
            Self::InterimStatus { status } => {
                write!(formatter, "the response is an interim status {status}")
            }
        }
    }
}

impl std::error::Error for HeadRefused {}

pub(crate) fn end_of_head(received: &[u8]) -> Option<usize> {
    received
        .windows(HEAD_END.len())
        .position(|window| window == HEAD_END.as_bytes())
        .and_then(|at| at.checked_add(HEAD_END.len()))
}

impl ResponseHead {
    pub(crate) fn parse(head: &[u8]) -> Result<Self, HeadRefused> {
        let text = std::str::from_utf8(head).map_err(|_| HeadRefused::HeaderNotUnderstood)?;
        let mut lines = text.strip_suffix(HEAD_END).unwrap_or(text).split("\r\n");
        let status = status_of(lines.next().unwrap_or_default())?;
        let mut headers = Vec::new();
        for line in lines {
            if headers.len() == MOST_RESPONSE_HEADERS {
                return Err(HeadRefused::TooManyHeaders {
                    most: MOST_RESPONSE_HEADERS,
                });
            }
            let (name, value) = line
                .split_once(':')
                .filter(|(name, _)| is_a_token(name))
                .ok_or(HeadRefused::HeaderNotUnderstood)?;
            headers.push((name.to_ascii_lowercase(), value.trim().to_owned()));
        }
        Ok(Self { status, headers })
    }

    pub(crate) fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(header, _)| header == name)
            .map(|(_, value)| value.as_str())
    }

    pub(crate) fn headers_named<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> {
        self.headers
            .iter()
            .filter(move |(header, _)| header == name)
            .map(|(_, value)| value.as_str())
    }
}

fn status_of(line: &str) -> Result<u16, HeadRefused> {
    let mut parts = line.splitn(3, ' ');
    let version = parts.next().unwrap_or_default();
    if !matches!(version, "HTTP/1.1" | "HTTP/1.0") {
        return Err(HeadRefused::StatusLineNotUnderstood);
    }
    let status = parts
        .next()
        .filter(|code| code.len() == 3)
        .and_then(|code| code.parse::<u16>().ok())
        .filter(|status| (100..600).contains(status))
        .ok_or(HeadRefused::StatusLineNotUnderstood)?;
    if status < 200 {
        return Err(HeadRefused::InterimStatus { status });
    }
    Ok(status)
}

fn is_a_token(name: &str) -> bool {
    !name.is_empty()
        && name.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(
                    byte,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn a_head_gives_its_status_and_headers_by_lowercase_name() {
        let head = ResponseHead::parse(
            b"HTTP/1.1 206 Partial Content\r\nContent-Length: 512\r\nX-A: 1\r\nx-a: 2\r\n\r\n",
        )
        .unwrap();
        assert_eq!(head.status, 206);
        assert_eq!(head.header("content-length"), Some("512"));
        assert_eq!(head.headers_named("x-a").collect::<Vec<_>>(), ["1", "2"]);
    }

    #[test]
    fn a_head_with_more_than_64_headers_is_refused() {
        let mut head = b"HTTP/1.1 200 OK\r\n".to_vec();
        for _ in 0..=MOST_RESPONSE_HEADERS {
            head.extend_from_slice(b"X: y\r\n");
        }
        head.extend_from_slice(b"\r\n");
        assert_eq!(
            ResponseHead::parse(&head),
            Err(HeadRefused::TooManyHeaders { most: 64 })
        );
    }

    #[test]
    fn anything_but_an_http_1_status_line_is_refused() {
        for head in [
            &b"HTTP/2 200 OK\r\n\r\n"[..],
            b"HTTP/1.1 20 OK\r\n\r\n",
            b"garbage\r\n\r\n",
        ] {
            assert_eq!(
                ResponseHead::parse(head),
                Err(HeadRefused::StatusLineNotUnderstood)
            );
        }
        assert_eq!(
            ResponseHead::parse(b"HTTP/1.1 100 Continue\r\n\r\n"),
            Err(HeadRefused::InterimStatus { status: 100 })
        );
    }

    #[test]
    fn the_end_of_a_head_is_found_after_its_blank_line() {
        assert_eq!(end_of_head(b"HTTP/1.1 200 OK\r\n\r\nbody"), Some(19));
        assert_eq!(end_of_head(b"HTTP/1.1 200 OK\r\n"), None);
    }
}

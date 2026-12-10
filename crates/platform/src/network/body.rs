use super::connection::{Connection, Received};
use super::response_head::{LARGEST_RESPONSE_HEAD, ResponseHead};
use super::{DownloadBudget, NetworkError};

const LONGEST_CHUNK_LINE: usize = 1024;
const NO_BODY_STATUSES: [u16; 2] = [204, 304];

enum Framing {
    Length(u64),
    Chunked,
    UntilClosed,
    Empty,
}

pub(crate) enum Taken {
    Whole,
    FirstBytes(u64),
}

pub(crate) fn receive_body(
    connection: &mut Connection,
    head: &ResponseHead,
    taken: &Taken,
    budget: &mut DownloadBudget,
) -> Result<Vec<u8>, NetworkError> {
    let mut body = Body {
        bytes: Vec::new(),
        most: match taken {
            Taken::Whole => None,
            Taken::FirstBytes(most) => Some(*most),
        },
    };
    match framing(head)? {
        Framing::Empty => {}
        Framing::Length(length) => {
            if body.most.is_none() {
                budget.refuse_more_than_left(length)?;
            }
            receive_exactly(connection, length, &mut body, budget)?;
        }
        Framing::Chunked => receive_chunks(connection, &mut body, budget)?,
        Framing::UntilClosed => receive_until_closed(connection, &mut body, budget)?,
    }
    Ok(body.bytes)
}

struct Body {
    bytes: Vec<u8>,
    most: Option<u64>,
}

impl Body {
    fn length(&self) -> u64 {
        u64::try_from(self.bytes.len()).unwrap_or(u64::MAX)
    }

    fn is_full(&self) -> bool {
        self.most.is_some_and(|most| self.length() >= most)
    }

    fn has_ended(&self, received: Received) -> Result<bool, NetworkError> {
        match received {
            Received::More => Ok(false),
            Received::Ended => Ok(true),
            Received::EndedWithoutCloseNotify if self.most.is_some() => Ok(true),
            Received::EndedWithoutCloseNotify => Err(NetworkError::EndedWithoutCloseNotify),
        }
    }

    fn take(&mut self, bytes: &[u8], budget: &mut DownloadBudget) -> Result<(), NetworkError> {
        let room = self
            .most
            .map_or(bytes.len(), |most| {
                usize::try_from(most.saturating_sub(self.length())).unwrap_or(usize::MAX)
            })
            .min(bytes.len());
        let kept = bytes.get(..room).unwrap_or_default();
        budget.take(u64::try_from(kept.len()).unwrap_or(u64::MAX))?;
        self.bytes.extend_from_slice(kept);
        Ok(())
    }
}

fn framing(head: &ResponseHead) -> Result<Framing, NetworkError> {
    if NO_BODY_STATUSES.contains(&head.status) {
        return Ok(Framing::Empty);
    }
    let mut codings = head.headers_named("transfer-encoding").peekable();
    let mut lengths = head.headers_named("content-length").peekable();
    if codings.peek().is_some() && lengths.peek().is_some() {
        return Err(NetworkError::BodyFramingNotUnderstood);
    }
    if codings.peek().is_some() {
        let mut each_coding = codings.flat_map(|value| value.split(',')).map(str::trim);
        let only_chunked = each_coding
            .next()
            .is_some_and(|coding| coding.eq_ignore_ascii_case("chunked"))
            && each_coding.next().is_none();
        return if only_chunked {
            Ok(Framing::Chunked)
        } else {
            Err(NetworkError::BodyFramingNotUnderstood)
        };
    }
    match lengths.next() {
        None => Ok(Framing::UntilClosed),
        Some(first) => {
            if lengths.any(|other| other != first) {
                return Err(NetworkError::BodyFramingNotUnderstood);
            }
            decimal(first)
                .map(Framing::Length)
                .ok_or(NetworkError::BodyFramingNotUnderstood)
        }
    }
}

fn decimal(text: &str) -> Option<u64> {
    (!text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit()))
        .then(|| text.parse().ok())
        .flatten()
}

fn receive_exactly(
    connection: &mut Connection,
    length: u64,
    body: &mut Body,
    budget: &mut DownloadBudget,
) -> Result<(), NetworkError> {
    let mut left = length;
    while left > 0 && !body.is_full() {
        if connection.unread().is_empty() && !matches!(connection.receive_more()?, Received::More) {
            return Err(NetworkError::BodyEndedEarly);
        }
        let available = connection.unread();
        let count = available
            .len()
            .min(usize::try_from(left).unwrap_or(usize::MAX));
        let bytes = available.get(..count).unwrap_or_default().to_vec();
        body.take(&bytes, budget)?;
        connection.consume(count);
        left = left.saturating_sub(u64::try_from(count).unwrap_or(u64::MAX));
    }
    Ok(())
}

fn receive_until_closed(
    connection: &mut Connection,
    body: &mut Body,
    budget: &mut DownloadBudget,
) -> Result<(), NetworkError> {
    loop {
        let bytes = connection.unread().to_vec();
        connection.consume(bytes.len());
        body.take(&bytes, budget)?;
        if body.is_full() {
            return Ok(());
        }
        if body.has_ended(connection.receive_more()?)? {
            let rest = connection.unread().to_vec();
            connection.consume(rest.len());
            return body.take(&rest, budget);
        }
    }
}

fn receive_chunks(
    connection: &mut Connection,
    body: &mut Body,
    budget: &mut DownloadBudget,
) -> Result<(), NetworkError> {
    loop {
        let line = receive_line(connection, LONGEST_CHUNK_LINE)?;
        let size = line.split(';').next().unwrap_or_default().trim();
        let size = (!size.is_empty()
            && size.len() <= 16
            && size.bytes().all(|byte| byte.is_ascii_hexdigit()))
        .then(|| u64::from_str_radix(size, 16).ok())
        .flatten()
        .ok_or(NetworkError::BodyFramingNotUnderstood)?;
        if size == 0 {
            return receive_trailers(connection);
        }
        if body.most.is_none() {
            budget.refuse_more_than_left(size)?;
        }
        receive_exactly(connection, size, body, budget)?;
        if body.is_full() {
            return Ok(());
        }
        if !receive_line(connection, 0)?.is_empty() {
            return Err(NetworkError::BodyFramingNotUnderstood);
        }
    }
}

fn receive_trailers(connection: &mut Connection) -> Result<(), NetworkError> {
    let mut trailer_bytes = 0usize;
    loop {
        let line = receive_line(connection, LARGEST_RESPONSE_HEAD)?;
        if line.is_empty() {
            return Ok(());
        }
        trailer_bytes = trailer_bytes.saturating_add(line.len());
        if trailer_bytes > LARGEST_RESPONSE_HEAD {
            return Err(NetworkError::BodyFramingNotUnderstood);
        }
    }
}

fn receive_line(connection: &mut Connection, longest: usize) -> Result<String, NetworkError> {
    loop {
        let unread = connection.unread();
        if let Some(end) = unread.windows(2).position(|pair| pair == b"\r\n") {
            let line = std::str::from_utf8(unread.get(..end).unwrap_or_default())
                .map_err(|_| NetworkError::BodyFramingNotUnderstood)?
                .to_owned();
            connection.consume(end.saturating_add(2));
            return Ok(line);
        }
        if unread.len() > longest.saturating_add(1) {
            return Err(NetworkError::BodyFramingNotUnderstood);
        }
        if !matches!(connection.receive_more()?, Received::More) {
            return Err(NetworkError::BodyEndedEarly);
        }
    }
}

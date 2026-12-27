use std::fmt;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, mpsc};
use std::time::Duration;

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, StreamOwned};

use super::response_head::{HeadRefused, LARGEST_RESPONSE_HEAD, ResponseHead, end_of_head};
use super::web_address::Host;
use super::{Deadline, NetworkError};
use crate::threads::start_thread;

const RECEIVE_CHUNK: usize = 16 * 1024;
const SHORTEST_WAIT: Duration = Duration::from_millis(1);
const MOST_UNANSWERED_LOOKUPS: usize = 4;

static UNANSWERED_LOOKUPS: LookupSlots = LookupSlots::new(MOST_UNANSWERED_LOOKUPS);

trait Transport: Read + Write + Send {}

impl<T: Read + Write + Send> Transport for T {}

pub(crate) struct Connection {
    stream: Box<dyn Transport>,
    received: Vec<u8>,
    consumed: usize,
}

#[derive(Clone, Copy)]
pub(crate) enum Received {
    More,
    Ended,
    EndedWithoutCloseNotify,
}

struct PacedSocket {
    socket: TcpStream,
    deadline: Deadline,
    pace: Pace,
}

struct Pace {
    receive_timeout: Duration,
    window_started: Duration,
    window_bytes: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BoundReached {
    OutOfTime { time: Duration },
    TooSlow { receive_timeout: Duration },
}

impl fmt::Display for BoundReached {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OutOfTime { .. } => write!(formatter, "the download's time is spent"),
            Self::TooSlow { .. } => write!(formatter, "the peer sends too slowly"),
        }
    }
}

impl std::error::Error for BoundReached {}

impl BoundReached {
    pub(crate) fn as_network_error(self) -> NetworkError {
        match self {
            Self::OutOfTime { time } => NetworkError::OutOfTime { time },
            Self::TooSlow { receive_timeout } => NetworkError::TooSlow { receive_timeout },
        }
    }
}

impl Connection {
    pub(crate) fn open(
        host: &Host,
        port: u16,
        connect_timeout: Duration,
        receive_timeout: Duration,
        deadline: Deadline,
    ) -> Result<Self, NetworkError> {
        let socket = connect(host, port, connect_timeout, deadline)?;
        Ok(Self {
            stream: Box::new(PacedSocket {
                socket,
                deadline,
                pace: Pace {
                    receive_timeout,
                    window_started: deadline.elapsed(),
                    window_bytes: 0,
                },
            }),
            received: Vec::new(),
            consumed: 0,
        })
    }

    pub(crate) fn secure(
        self,
        host: &Host,
        configuration: Arc<ClientConfig>,
    ) -> Result<Self, NetworkError> {
        let name = server_name(host)?;
        let session = ClientConnection::new(configuration, name).map_err(NetworkError::Tls)?;
        Ok(Self {
            stream: Box::new(StreamOwned::new(session, self.stream)),
            ..self
        })
    }

    pub(crate) fn send(&mut self, bytes: &[u8]) -> Result<(), NetworkError> {
        self.stream
            .write_all(bytes)
            .and_then(|()| self.stream.flush())
            .map_err(|error| classified(error, NetworkError::Send))
    }

    pub(crate) fn receive_head(&mut self) -> Result<ResponseHead, NetworkError> {
        loop {
            if let Some(end) = end_of_head(self.unread()) {
                if end > LARGEST_RESPONSE_HEAD {
                    break;
                }
                let head = ResponseHead::parse(self.unread().get(..end).unwrap_or_default())
                    .map_err(NetworkError::Head)?;
                self.consume(end);
                return Ok(head);
            }
            if self.unread().len() >= LARGEST_RESPONSE_HEAD {
                break;
            }
            match self.receive_more()? {
                Received::More => {}
                Received::Ended | Received::EndedWithoutCloseNotify => {
                    return Err(NetworkError::HeadEndedEarly);
                }
            }
        }
        Err(NetworkError::Head(HeadRefused::TooLarge {
            largest: LARGEST_RESPONSE_HEAD,
        }))
    }

    pub(crate) fn unread(&self) -> &[u8] {
        self.received.get(self.consumed..).unwrap_or_default()
    }

    pub(crate) fn consume(&mut self, bytes: usize) {
        self.consumed = self.consumed.saturating_add(bytes).min(self.received.len());
        if self.consumed == self.received.len() {
            self.received.clear();
            self.consumed = 0;
        }
    }

    pub(crate) fn receive_more(&mut self) -> Result<Received, NetworkError> {
        let mut chunk = [0u8; RECEIVE_CHUNK];
        match self.stream.read(&mut chunk) {
            Ok(0) => Ok(Received::Ended),
            Ok(count) => {
                self.received.drain(..self.consumed);
                self.consumed = 0;
                self.received
                    .extend_from_slice(chunk.get(..count).unwrap_or_default());
                Ok(Received::More)
            }
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => {
                Ok(Received::EndedWithoutCloseNotify)
            }
            Err(error) => Err(classified(error, NetworkError::Receive)),
        }
    }
}

impl Read for PacedSocket {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        loop {
            let now = self.deadline.elapsed();
            let wait = self
                .deadline
                .left()
                .and_then(|left| Ok(left.min(self.pace.window_left(now)?)))
                .map_err(io::Error::other)?;
            self.socket
                .set_read_timeout(Some(wait.max(SHORTEST_WAIT)))?;
            match self.socket.read(buffer) {
                Ok(count) => {
                    self.pace.received(count);
                    return Ok(count);
                }
                Err(error) if is_a_wait(&error) => {}
                Err(error) => return Err(error),
            }
        }
    }
}

impl Write for PacedSocket {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let wait = self
            .deadline
            .left()
            .map_err(io::Error::other)?
            .min(self.pace.receive_timeout);
        self.socket
            .set_write_timeout(Some(wait.max(SHORTEST_WAIT)))?;
        match self.socket.write(bytes) {
            Err(error) if is_a_wait(&error) => {
                let reached = match self.deadline.left() {
                    Err(reached) => reached,
                    Ok(_) => BoundReached::TooSlow {
                        receive_timeout: self.pace.receive_timeout,
                    },
                };
                Err(io::Error::other(reached))
            }
            written => written,
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        self.socket.flush()
    }
}

impl Pace {
    fn window_left(&mut self, now: Duration) -> Result<Duration, BoundReached> {
        let window_ends = self.window_started.saturating_add(self.receive_timeout);
        if now < window_ends {
            return Ok(window_ends.saturating_sub(now));
        }
        let needed = self.receive_timeout.as_secs().max(1);
        if self.window_bytes < needed {
            return Err(BoundReached::TooSlow {
                receive_timeout: self.receive_timeout,
            });
        }
        self.window_started = now;
        self.window_bytes = 0;
        Ok(self.receive_timeout)
    }

    fn received(&mut self, count: usize) {
        self.window_bytes = self
            .window_bytes
            .saturating_add(u64::try_from(count).unwrap_or(u64::MAX));
    }
}

fn is_a_wait(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted
    )
}

fn classified(error: io::Error, otherwise: fn(io::Error) -> NetworkError) -> NetworkError {
    let inner = error.get_ref();
    if let Some(reached) = inner.and_then(|inner| inner.downcast_ref::<BoundReached>()) {
        return reached.as_network_error();
    }
    if let Some(tls) = inner.and_then(|inner| inner.downcast_ref::<rustls::Error>()) {
        return NetworkError::Tls(tls.clone());
    }
    otherwise(error)
}

fn server_name(host: &Host) -> Result<ServerName<'static>, NetworkError> {
    match host {
        Host::Address(address) => Ok(ServerName::IpAddress((*address).into())),
        Host::Name(name) => ServerName::try_from(name.clone())
            .map_err(|_| NetworkError::NotAServerName { host: name.clone() }),
    }
}

fn connect(
    host: &Host,
    port: u16,
    connect_timeout: Duration,
    deadline: Deadline,
) -> Result<TcpStream, NetworkError> {
    let started = deadline.elapsed();
    let time_left = || {
        let spent = deadline.elapsed().saturating_sub(started);
        let left = connect_timeout.saturating_sub(spent);
        if left.is_zero() {
            return Err(NetworkError::ConnectTimedOut {
                host: host.to_string(),
                time: connect_timeout,
            });
        }
        Ok(left.min(deadline.left().map_err(BoundReached::as_network_error)?))
    };
    let addresses = match host {
        Host::Address(address) => vec![SocketAddr::new(*address, port)],
        Host::Name(name) => resolve(name, port, time_left()?)?,
    };
    let mut last_failure = None;
    for address in addresses {
        match TcpStream::connect_timeout(&address, time_left()?) {
            Ok(socket) => return Ok(socket),
            Err(error) => last_failure = Some(error),
        }
    }
    Err(match last_failure {
        Some(error) => NetworkError::Connect(error),
        None => NetworkError::NoAddressFor {
            host: host.to_string(),
        },
    })
}

struct LookupSlots {
    taken: AtomicUsize,
    most: usize,
}

struct LookupSlot {
    slots: &'static LookupSlots,
}

impl LookupSlots {
    const fn new(most: usize) -> Self {
        Self {
            taken: AtomicUsize::new(0),
            most,
        }
    }

    fn take(&'static self) -> Option<LookupSlot> {
        self.taken
            .try_update(Ordering::AcqRel, Ordering::Acquire, |taken| {
                (taken < self.most).then(|| taken.saturating_add(1))
            })
            .ok()
            .map(|_| LookupSlot { slots: self })
    }

    #[cfg(test)]
    fn taken(&self) -> usize {
        self.taken.load(Ordering::Acquire)
    }
}

impl Drop for LookupSlot {
    fn drop(&mut self) {
        self.slots.taken.fetch_sub(1, Ordering::AcqRel);
    }
}

fn resolve(name: &str, port: u16, wait: Duration) -> Result<Vec<SocketAddr>, NetworkError> {
    let asked = name.to_owned();
    resolve_with(&UNANSWERED_LOOKUPS, name, wait, move || {
        (asked.as_str(), port)
            .to_socket_addrs()
            .map(Iterator::collect::<Vec<_>>)
    })
}

fn resolve_with(
    slots: &'static LookupSlots,
    name: &str,
    wait: Duration,
    lookup: impl FnOnce() -> io::Result<Vec<SocketAddr>> + Send + 'static,
) -> Result<Vec<SocketAddr>, NetworkError> {
    let slot = slots
        .take()
        .ok_or(NetworkError::TooManyUnansweredLookups { most: slots.most })?;
    let (answer, answered) = mpsc::channel();
    start_thread(move || {
        let addresses = lookup();
        drop(slot);
        let _ = answer.send(addresses);
    })
    .map_err(NetworkError::CannotResolve)?;
    match answered.recv_timeout(wait) {
        Ok(Ok(addresses)) => Ok(addresses),
        Ok(Err(error)) => Err(NetworkError::NotResolved {
            host: name.to_owned(),
            reason: error,
        }),
        Err(_) => Err(NetworkError::ConnectTimedOut {
            host: name.to_owned(),
            time: wait,
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[test]
    #[cfg_attr(miri, ignore = "Miri cannot wait with a timeout on a channel")]
    fn a_lookup_that_timed_out_keeps_its_slot_until_it_is_answered() {
        static SLOTS: LookupSlots = LookupSlots::new(2);
        let (release, released) = mpsc::channel::<()>();
        let released = Arc::new(Mutex::new(released));
        let hanging = || {
            let released = Arc::clone(&released);
            move || {
                let _ = released.lock().map(|released| released.recv());
                Ok(Vec::new())
            }
        };
        let gone = Duration::from_millis(1);
        let patient = Duration::from_secs(10);

        assert!(matches!(
            resolve_with(&SLOTS, "hanging.example", gone, hanging()),
            Err(NetworkError::ConnectTimedOut { .. })
        ));
        assert!(resolve_with(&SLOTS, "answered.example", patient, || Ok(Vec::new())).is_ok());
        assert!(matches!(
            resolve_with(&SLOTS, "hanging.example", gone, hanging()),
            Err(NetworkError::ConnectTimedOut { .. })
        ));
        assert!(matches!(
            resolve_with(&SLOTS, "refused.example", patient, || Ok(Vec::new())),
            Err(NetworkError::TooManyUnansweredLookups { most: 2 })
        ));

        release.send(()).unwrap();
        release.send(()).unwrap();
        while SLOTS.taken() > 0 {
            std::thread::yield_now();
        }
        assert!(resolve_with(&SLOTS, "answered.example", patient, || Ok(Vec::new())).is_ok());
    }

    struct ScriptedReads {
        reads: std::vec::IntoIter<Vec<u8>>,
    }

    impl Read for ScriptedReads {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            let Some(next) = self.reads.next() else {
                return Ok(0);
            };
            buffer[..next.len()].copy_from_slice(&next);
            Ok(next.len())
        }
    }

    impl Write for ScriptedReads {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn the_receive_buffer_holds_only_what_is_unread_and_one_receive_chunk() {
        let chunk_count = 500;
        let chunk = "0123456789".repeat(40);
        let mut reads = vec![b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n190".to_vec()];
        reads.extend((1..chunk_count).map(|_| format!("\r\n{chunk}\r\n190").into_bytes()));
        reads.push(format!("\r\n{chunk}\r\n0\r\n\r\n").into_bytes());
        let mut connection = Connection {
            stream: Box::new(ScriptedReads {
                reads: reads.into_iter(),
            }),
            received: Vec::new(),
            consumed: 0,
        };
        let mut budget = super::super::DownloadBudget::new(u64::MAX, Duration::from_secs(600));

        let head = connection.receive_head().unwrap();
        let body = super::super::body::receive_body(
            &mut connection,
            &head,
            super::super::Wanted::Whole,
            &mut budget,
        )
        .unwrap();

        assert_eq!(body.len(), chunk_count * chunk.len());
        assert!(connection.received.capacity() <= 2 * (LARGEST_RESPONSE_HEAD + RECEIVE_CHUNK));
    }

    fn pace(receive_timeout_seconds: u64) -> Pace {
        Pace {
            receive_timeout: Duration::from_secs(receive_timeout_seconds),
            window_started: Duration::ZERO,
            window_bytes: 0,
        }
    }

    #[test]
    fn a_window_with_fewer_bytes_than_its_seconds_is_too_slow() {
        let mut slow = pace(10);
        slow.received(9);
        assert_eq!(
            slow.window_left(Duration::from_secs(4)),
            Ok(Duration::from_secs(6))
        );
        assert!(matches!(
            slow.window_left(Duration::from_secs(10)),
            Err(BoundReached::TooSlow { .. })
        ));
    }

    #[test]
    fn a_window_with_a_byte_a_second_starts_the_next() {
        let mut steady = pace(10);
        steady.received(10);
        assert_eq!(
            steady.window_left(Duration::from_secs(11)),
            Ok(Duration::from_secs(10))
        );
        assert!(matches!(
            steady.window_left(Duration::from_secs(21)),
            Err(BoundReached::TooSlow { .. })
        ));
    }
}

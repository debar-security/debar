use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::Duration;

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, StreamOwned};

use super::response_head::{HeadRefused, LARGEST_RESPONSE_HEAD, ResponseHead, end_of_head};
use super::web_address::Host;
use super::{DownloadBudget, NetworkError};

const RECEIVE_CHUNK: usize = 16 * 1024;
const SHORTEST_WAIT: Duration = Duration::from_millis(1);

trait Transport: Read + Write + Send {}

impl<T: Read + Write + Send> Transport for T {}

pub(crate) struct Connection {
    socket: TcpStream,
    stream: Box<dyn Transport>,
    pace: Pace,
    received: Vec<u8>,
    consumed: usize,
}

struct Pace {
    receive_timeout: Duration,
    window_started: Duration,
    window_bytes: u64,
}

pub(crate) enum Received {
    More,
    Ended,
}

impl Connection {
    pub(crate) fn open(
        host: &Host,
        port: u16,
        connect_timeout: Duration,
        receive_timeout: Duration,
        budget: &DownloadBudget,
    ) -> Result<Self, NetworkError> {
        let socket = connect(host, port, connect_timeout, budget)?;
        let stream = socket.try_clone().map_err(NetworkError::Connect)?;
        Ok(Self {
            socket,
            stream: Box::new(stream),
            pace: Pace {
                receive_timeout,
                window_started: budget.elapsed(),
                window_bytes: 0,
            },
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

    pub(crate) fn send(
        &mut self,
        bytes: &[u8],
        budget: &DownloadBudget,
    ) -> Result<(), NetworkError> {
        let wait = budget
            .time_left()?
            .min(self.pace.receive_timeout)
            .max(SHORTEST_WAIT);
        self.socket
            .set_write_timeout(Some(wait))
            .map_err(NetworkError::Send)?;
        self.stream
            .write_all(bytes)
            .and_then(|()| self.stream.flush())
            .map_err(|error| classified(error, NetworkError::Send))
    }

    pub(crate) fn receive_head(
        &mut self,
        budget: &DownloadBudget,
    ) -> Result<ResponseHead, NetworkError> {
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
            if let Received::Ended = self.receive_more(budget)? {
                return Err(NetworkError::HeadEndedEarly);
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

    pub(crate) fn receive_more(
        &mut self,
        budget: &DownloadBudget,
    ) -> Result<Received, NetworkError> {
        let mut chunk = [0u8; RECEIVE_CHUNK];
        loop {
            let now = budget.elapsed();
            let wait = budget.time_left()?.min(self.pace.window_left(now)?);
            self.socket
                .set_read_timeout(Some(wait.max(SHORTEST_WAIT)))
                .map_err(NetworkError::Receive)?;
            match self.stream.read(&mut chunk) {
                Ok(0) => return Ok(Received::Ended),
                Ok(count) => {
                    self.pace.received(count);
                    self.received
                        .extend_from_slice(chunk.get(..count).unwrap_or_default());
                    return Ok(Received::More);
                }
                Err(error) if is_a_wait(&error) => {}
                Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => {
                    return Ok(Received::Ended);
                }
                Err(error) => return Err(classified(error, NetworkError::Receive)),
            }
        }
    }
}

impl Pace {
    fn window_left(&mut self, now: Duration) -> Result<Duration, NetworkError> {
        let window_ends = self.window_started.saturating_add(self.receive_timeout);
        if now < window_ends {
            return Ok(window_ends.saturating_sub(now));
        }
        let needed = self.receive_timeout.as_secs().max(1);
        if self.window_bytes < needed {
            return Err(NetworkError::TooSlow {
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
    match error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<rustls::Error>())
    {
        Some(tls) => NetworkError::Tls(tls.clone()),
        None => otherwise(error),
    }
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
    budget: &DownloadBudget,
) -> Result<TcpStream, NetworkError> {
    let started = budget.elapsed();
    let time_left = || {
        let spent = budget.elapsed().saturating_sub(started);
        let left = connect_timeout.saturating_sub(spent);
        if left.is_zero() {
            return Err(NetworkError::ConnectTimedOut {
                host: host.to_string(),
                time: connect_timeout,
            });
        }
        Ok(left.min(budget.time_left()?))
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

fn resolve(name: &str, port: u16, wait: Duration) -> Result<Vec<SocketAddr>, NetworkError> {
    let (answer, answered) = mpsc::channel();
    let asked = name.to_owned();
    thread::Builder::new()
        .name("debar-resolve".to_owned())
        .spawn(move || {
            let addresses = (asked.as_str(), port)
                .to_socket_addrs()
                .map(Iterator::collect::<Vec<_>>);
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
            slow.window_left(Duration::from_secs(4)).ok(),
            Some(Duration::from_secs(6))
        );
        assert!(matches!(
            slow.window_left(Duration::from_secs(10)),
            Err(NetworkError::TooSlow { .. })
        ));
    }

    #[test]
    fn a_window_with_a_byte_a_second_starts_the_next() {
        let mut steady = pace(10);
        steady.received(10);
        assert_eq!(
            steady.window_left(Duration::from_secs(11)).ok(),
            Some(Duration::from_secs(10))
        );
        assert!(matches!(
            steady.window_left(Duration::from_secs(21)),
            Err(NetworkError::TooSlow { .. })
        ));
    }
}

use std::fmt;
use std::io;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use rustls::ClientConfig;

mod body;
mod connection;
mod proxy;
mod response_head;
mod retry_after;
mod trusted_certificates;
mod web_address;

pub use proxy::{Proxy, ProxyCredentials, ProxyRefused};
pub use response_head::{HeadRefused, LARGEST_RESPONSE_HEAD, MOST_RESPONSE_HEADERS};
pub use retry_after::LONGEST_RETRY_AFTER;
pub use trusted_certificates::{TrustRefused, TrustSource};
pub use web_address::{Host, Scheme, WebAddress, WebAddressRefused};

use crate::clock::time_since_the_epoch;
use crate::stopwatch::Stopwatch;
use crate::threads::ThreadsError;
use body::receive_body;
use connection::{BoundReached, Connection};
use retry_after::retry_after;
use trusted_certificates::client_configuration;

pub const MOST_REDIRECTS: usize = 3;

const REDIRECT_STATUSES: [u16; 5] = [301, 302, 303, 307, 308];
const NOT_FOUND_STATUSES: [u16; 2] = [404, 410];
const RETRY_LATER_STATUSES: [u16; 2] = [429, 503];
const PARTIAL_CONTENT: u16 = 206;
const FROM_THE_START: &str = "bytes 0-";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetworkBounds {
    pub connect_timeout: Duration,
    pub receive_timeout: Duration,
}

pub struct WebClient {
    trust: TrustSource,
    tls: Mutex<Option<Arc<ClientConfig>>>,
    proxy: Option<Proxy>,
    bounds: NetworkBounds,
    user_agent: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Wanted {
    Whole,
    WholeOfAtMost(u64),
    FirstBytes(u64),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WebAnswer {
    Found(Vec<u8>),
    NotFound,
    RetryLater(Option<Duration>),
    Refused { status: u16 },
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct Deadline {
    stopwatch: Stopwatch,
    time: Duration,
}

pub struct DownloadBudget {
    deadline: Deadline,
    most_bytes: u64,
    bytes_left: u64,
}

#[derive(Debug)]
pub enum NetworkError {
    OutOfTime {
        time: Duration,
    },
    TooSlow {
        receive_timeout: Duration,
    },
    TooLarge {
        most_bytes: u64,
    },
    LongerThanTheFileMayBe {
        most_bytes: u64,
    },
    CannotResolve(ThreadsError),
    TooManyUnansweredLookups {
        most: usize,
    },
    NotResolved {
        host: String,
        reason: io::Error,
    },
    NoAddressFor {
        host: String,
    },
    ConnectTimedOut {
        host: String,
        time: Duration,
    },
    Connect(io::Error),
    NotAServerName {
        host: String,
    },
    Trust(TrustRefused),
    Tls(rustls::Error),
    Send(io::Error),
    Receive(io::Error),
    Head(HeadRefused),
    HeadEndedEarly,
    BodyEndedEarly,
    BodyFramingNotUnderstood,
    TooManyRedirects {
        most: usize,
    },
    RedirectWithoutLocation {
        from: String,
    },
    RedirectNotUnderstood {
        from: String,
        reason: WebAddressRefused,
    },
    RedirectFromHttpsToHttp {
        from: String,
        to: String,
    },
    TunnelRefused {
        proxy: String,
        status: u16,
    },
    EndedWithoutCloseNotify,
    PartialContentNotAsked,
    PartialContentNotFromTheStart,
    BytesBeforeTheTunnel {
        proxy: String,
    },
}

impl WebClient {
    #[must_use]
    pub fn new(
        trust: TrustSource,
        proxy: Option<Proxy>,
        bounds: NetworkBounds,
        user_agent: &str,
    ) -> Self {
        Self {
            trust,
            tls: Mutex::new(None),
            proxy,
            bounds,
            user_agent: user_agent.to_owned(),
        }
    }

    pub fn get(
        &self,
        address: &WebAddress,
        wanted: Wanted,
        budget: &mut DownloadBudget,
    ) -> Result<WebAnswer, NetworkError> {
        let mut address = address.clone();
        let mut redirects = 0;
        loop {
            match self.exchange(&address, wanted, budget)? {
                Exchange::Answered(answer) => return Ok(answer),
                Exchange::Redirected(location) => {
                    if redirects == MOST_REDIRECTS {
                        return Err(NetworkError::TooManyRedirects {
                            most: MOST_REDIRECTS,
                        });
                    }
                    address = next_address(&address, &location)?;
                    redirects = redirects.saturating_add(1);
                }
            }
        }
    }

    fn exchange(
        &self,
        address: &WebAddress,
        wanted: Wanted,
        budget: &mut DownloadBudget,
    ) -> Result<Exchange, NetworkError> {
        let mut connection = self.connect(address, budget)?;
        connection.send(request(address, wanted, &self.user_agent).as_bytes())?;
        let head = connection.receive_head()?;
        let status = head.status;
        if status == PARTIAL_CONTENT {
            refuse_a_range_not_asked_for(&head, wanted)?;
        }
        if REDIRECT_STATUSES.contains(&status) {
            let location =
                head.header("location")
                    .ok_or_else(|| NetworkError::RedirectWithoutLocation {
                        from: address.to_string(),
                    })?;
            return Ok(Exchange::Redirected(location.to_owned()));
        }
        let answer = if (200..300).contains(&status) {
            WebAnswer::Found(receive_body(&mut connection, &head, wanted, budget)?)
        } else if NOT_FOUND_STATUSES.contains(&status) {
            WebAnswer::NotFound
        } else if RETRY_LATER_STATUSES.contains(&status) {
            let now = time_since_the_epoch().ok();
            WebAnswer::RetryLater(
                head.header("retry-after")
                    .and_then(|value| retry_after(value, now)),
            )
        } else {
            WebAnswer::Refused { status }
        };
        Ok(Exchange::Answered(answer))
    }

    fn connect(
        &self,
        target: &WebAddress,
        budget: &DownloadBudget,
    ) -> Result<Connection, NetworkError> {
        let first_hop = self.proxy.as_ref().map_or(target, Proxy::address);
        let mut connection = Connection::open(
            first_hop.host(),
            first_hop.port(),
            self.bounds.connect_timeout,
            self.bounds.receive_timeout,
            budget.deadline(),
        )?;
        if first_hop.scheme() == Scheme::Https {
            connection = connection.secure(first_hop.host(), self.tls_configuration()?)?;
        }
        if let Some(proxy) = &self.proxy {
            open_the_tunnel(&mut connection, proxy, target)?;
            if target.scheme() == Scheme::Https {
                connection = connection.secure(target.host(), self.tls_configuration()?)?;
            }
        }
        Ok(connection)
    }

    fn tls_configuration(&self) -> Result<Arc<ClientConfig>, NetworkError> {
        let mut loaded = self.tls.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(configuration) = loaded.as_ref() {
            return Ok(Arc::clone(configuration));
        }
        let configuration = client_configuration(&self.trust).map_err(NetworkError::Trust)?;
        *loaded = Some(Arc::clone(&configuration));
        Ok(configuration)
    }
}

enum Exchange {
    Answered(WebAnswer),
    Redirected(String),
}

fn next_address(from: &WebAddress, location: &str) -> Result<WebAddress, NetworkError> {
    let to =
        from.redirected_to(location)
            .map_err(|reason| NetworkError::RedirectNotUnderstood {
                from: from.to_string(),
                reason,
            })?;
    if from.scheme() == Scheme::Https && to.scheme() == Scheme::Http {
        return Err(NetworkError::RedirectFromHttpsToHttp {
            from: from.to_string(),
            to: to.to_string(),
        });
    }
    Ok(to)
}

fn refuse_a_range_not_asked_for(
    head: &response_head::ResponseHead,
    wanted: Wanted,
) -> Result<(), NetworkError> {
    match wanted {
        Wanted::Whole | Wanted::WholeOfAtMost(_) => Err(NetworkError::PartialContentNotAsked),
        Wanted::FirstBytes(_) => {
            let from_the_start = head
                .header("content-range")
                .is_some_and(|range| range.starts_with(FROM_THE_START));
            if from_the_start {
                Ok(())
            } else {
                Err(NetworkError::PartialContentNotFromTheStart)
            }
        }
    }
}

fn request(address: &WebAddress, wanted: Wanted, user_agent: &str) -> String {
    let range = match wanted {
        Wanted::Whole | Wanted::WholeOfAtMost(_) => String::new(),
        Wanted::FirstBytes(most) => {
            format!("Range: bytes=0-{}\r\n", most.saturating_sub(1))
        }
    };
    format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: {user_agent}\r\nAccept: */*\r\nConnection: close\r\n{range}\r\n",
        address.path(),
        address.host_header(),
    )
}

fn open_the_tunnel(
    connection: &mut Connection,
    proxy: &Proxy,
    target: &WebAddress,
) -> Result<(), NetworkError> {
    connection.send(proxy.tunnel_request(target).as_bytes())?;
    let head = connection.receive_head()?;
    if !(200..300).contains(&head.status) {
        return Err(NetworkError::TunnelRefused {
            proxy: proxy.address().to_string(),
            status: head.status,
        });
    }
    if !connection.unread().is_empty() {
        return Err(NetworkError::BytesBeforeTheTunnel {
            proxy: proxy.address().to_string(),
        });
    }
    Ok(())
}

impl Deadline {
    pub(crate) fn elapsed(&self) -> Duration {
        self.stopwatch.elapsed()
    }

    pub(crate) fn left(&self) -> Result<Duration, BoundReached> {
        let left = self.time.saturating_sub(self.elapsed());
        if left.is_zero() {
            return Err(BoundReached::OutOfTime { time: self.time });
        }
        Ok(left)
    }
}

impl DownloadBudget {
    #[must_use]
    pub fn new(most_bytes: u64, time: Duration) -> Self {
        Self {
            deadline: Deadline {
                stopwatch: Stopwatch::start(),
                time,
            },
            most_bytes,
            bytes_left: most_bytes,
        }
    }

    #[must_use]
    pub fn bytes_left(&self) -> u64 {
        self.bytes_left
    }

    pub(crate) fn deadline(&self) -> Deadline {
        self.deadline
    }

    pub(crate) fn refuse_more_than_left(&self, bytes: u64) -> Result<(), NetworkError> {
        if bytes > self.bytes_left {
            return Err(NetworkError::TooLarge {
                most_bytes: self.most_bytes,
            });
        }
        Ok(())
    }

    pub(crate) fn take(&mut self, bytes: u64) -> Result<(), NetworkError> {
        self.refuse_more_than_left(bytes)?;
        self.bytes_left = self.bytes_left.saturating_sub(bytes);
        Ok(())
    }
}

impl fmt::Display for NetworkError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OutOfTime { time } => write!(
                formatter,
                "the download took longer than its {} s",
                time.as_secs()
            ),
            Self::TooSlow { receive_timeout } => write!(
                formatter,
                "the download received less than one byte a second for {} s",
                receive_timeout.as_secs()
            ),
            Self::TooLarge { most_bytes } => write!(
                formatter,
                "the download is larger than the {most_bytes} bytes allowed"
            ),
            Self::LongerThanTheFileMayBe { most_bytes } => write!(
                formatter,
                "the file is larger than the {most_bytes} bytes it may hold"
            ),
            Self::CannotResolve(reason) => {
                write!(formatter, "cannot start resolving a host name: {reason}")
            }
            Self::TooManyUnansweredLookups { most } => write!(
                formatter,
                "{most} host name lookups are still unanswered, so no other is started until one is"
            ),
            Self::NotResolved { host, reason } => {
                write!(formatter, "cannot resolve {host}: {reason}")
            }
            Self::NoAddressFor { host } => write!(formatter, "{host} has no address"),
            Self::ConnectTimedOut { host, time } => write!(
                formatter,
                "cannot connect to {host} within {} s",
                time.as_secs()
            ),
            Self::Connect(reason) => write!(formatter, "cannot connect: {reason}"),
            Self::NotAServerName { host } => {
                write!(formatter, "{host} is not a name TLS can verify")
            }
            Self::Trust(reason) => write!(formatter, "{reason}"),
            Self::Tls(reason) => write!(formatter, "TLS refused the connection: {reason}"),
            Self::Send(reason) => write!(formatter, "cannot send the request: {reason}"),
            Self::Receive(reason) => write!(formatter, "cannot receive the response: {reason}"),
            Self::Head(reason) => write!(formatter, "{reason}"),
            Self::HeadEndedEarly => {
                write!(
                    formatter,
                    "the connection ended before the response head did"
                )
            }
            Self::BodyEndedEarly => {
                write!(
                    formatter,
                    "the connection ended before the response body did"
                )
            }
            Self::BodyFramingNotUnderstood => write!(
                formatter,
                "the response's length or transfer encoding is not understood"
            ),
            Self::TooManyRedirects { most } => {
                write!(formatter, "more than {most} redirects")
            }
            Self::RedirectWithoutLocation { from } => {
                write!(formatter, "{from} redirects without naming where")
            }
            Self::RedirectNotUnderstood { from, reason } => {
                write!(formatter, "{from} redirects to an address that {reason}")
            }
            Self::RedirectFromHttpsToHttp { from, to } => write!(
                formatter,
                "{from} redirects from HTTPS to plain HTTP ({to}), which is never followed"
            ),
            Self::TunnelRefused { proxy, status } => write!(
                formatter,
                "the proxy {proxy} refused the tunnel with status {status}"
            ),
            Self::EndedWithoutCloseNotify => write!(
                formatter,
                "the TLS connection ended without saying so, so the response may be cut short"
            ),
            Self::PartialContentNotAsked => write!(
                formatter,
                "the server answered with part of a file when the whole was asked for"
            ),
            Self::PartialContentNotFromTheStart => write!(
                formatter,
                "the server answered a range with one not starting at the first byte"
            ),
            Self::BytesBeforeTheTunnel { proxy } => write!(
                formatter,
                "the proxy {proxy} sent bytes before the tunnel was open"
            ),
        }
    }
}

impl std::error::Error for NetworkError {}

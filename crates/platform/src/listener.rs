mod passed_in;
mod peer_credentials;
mod socket_address;
mod socket_setup;

use std::fmt;
use std::io::{self, Read as _, Write as _};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::num::NonZeroU32;
use std::os::fd::{AsFd, AsRawFd as _, BorrowedFd, OwnedFd};
use std::os::unix::fs::{FileTypeExt as _, PermissionsExt as _};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::descriptor_passing::{self, OneByte};
use passed_in::{MalformedVariable, PassedDescriptors};

pub(crate) use passed_in::note_a_socket_made;
use socket_address::SocketAddress;

const SHORTEST_WAIT: Duration = Duration::from_micros(1);
const DISCARD_BUFFER_BYTES: usize = 16 * 1024;
const MOST_PERMISSION_BITS: u32 = 0o777;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SocketMode(u32);

impl SocketMode {
    #[must_use]
    pub fn new(permission_bits: u32) -> Option<Self> {
        (permission_bits <= MOST_PERMISSION_BITS).then_some(Self(permission_bits))
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Deadline(Ends);

#[derive(Debug, Clone, Copy)]
enum Ends {
    At(Instant),
    BeyondTheClock,
}

impl Deadline {
    #[must_use]
    pub fn after(wait: Duration) -> Self {
        Self(
            Instant::now()
                .checked_add(wait)
                .map_or(Ends::BeyondTheClock, Ends::At),
        )
    }

    fn wait_left(self) -> Option<Duration> {
        match self.0 {
            Ends::At(at) => {
                Some(at.saturating_duration_since(Instant::now())).filter(|left| !left.is_zero())
            }
            Ends::BeyondTheClock => Some(Duration::MAX),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiscardBounds {
    pub time: Duration,
    pub bytes: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClosedAfter {
    ClientEnded,
    DiscardBytes,
    DiscardTime,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Peer {
    Network(SocketAddr),
    Local(LocalPeer),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LocalPeer {
    pub user: u32,
    pub group: u32,
    pub process: Option<ProcessNumberForLogsOnly>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcessNumberForLogsOnly(NonZeroU32);

impl ProcessNumberForLogsOnly {
    #[must_use]
    pub fn as_logged(self) -> u32 {
        self.0.get()
    }
}

impl fmt::Display for ProcessNumberForLogsOnly {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "process {}", self.0)
    }
}

#[derive(Debug)]
pub enum AcceptError {
    ConnectionLost(io::Error),
    OutOfResources(io::Error),
    ListenerFailed(io::Error),
}

impl fmt::Display for AcceptError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ConnectionLost(error) => write!(
                formatter,
                "a connection was lost before it was accepted: {error}"
            ),
            Self::OutOfResources(error) => write!(
                formatter,
                "cannot accept a connection for want of descriptors or memory: {error}"
            ),
            Self::ListenerFailed(error) => write!(formatter, "the listener failed: {error}"),
        }
    }
}

impl std::error::Error for AcceptError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListenerStep {
    Inspect,
    RemoveLeftSocket,
    Create,
    Configure,
    Bind,
    SetMode,
    Listen,
}

impl fmt::Display for ListenerStep {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Inspect => "inspect what is at the socket's path",
            Self::RemoveLeftSocket => "remove the socket a gone listener left",
            Self::Create => "make a socket",
            Self::Configure => "configure the socket",
            Self::Bind => "bind the socket to its address",
            Self::SetMode => "set the socket's mode",
            Self::Listen => "listen on the socket",
        })
    }
}

#[derive(Debug)]
pub enum ListenerError {
    UnusablePath {
        path: PathBuf,
    },
    SomethingListensAt {
        path: PathBuf,
    },
    NotASocketAt {
        path: PathBuf,
    },
    PassedVariableMalformed {
        variable: &'static str,
    },
    PassedNotAListeningStreamSocket {
        descriptor: i32,
    },
    PassedOfAnotherFamily {
        descriptor: i32,
    },
    PassedAfterASocketWasMade,
    Failed {
        step: ListenerStep,
        error: io::Error,
    },
}

impl fmt::Display for ListenerError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnusablePath { path } => write!(
                formatter,
                "{} cannot name a socket: it is empty, holds a zero byte or is longer than 107 bytes",
                path.display()
            ),
            Self::SomethingListensAt { path } => write!(
                formatter,
                "something already listens on the socket at {}",
                path.display()
            ),
            Self::NotASocketAt { path } => write!(
                formatter,
                "{} is taken by something that is not a socket",
                path.display()
            ),
            Self::PassedVariableMalformed { variable } => write!(
                formatter,
                "{variable}, set by the service manager, is not a plain number in range"
            ),
            Self::PassedNotAListeningStreamSocket { descriptor } => write!(
                formatter,
                "passed descriptor {descriptor} is not a listening stream socket"
            ),
            Self::PassedOfAnotherFamily { descriptor } => write!(
                formatter,
                "passed descriptor {descriptor} listens on neither a network nor a local socket"
            ),
            Self::PassedAfterASocketWasMade => write!(
                formatter,
                "passed listeners are taken only before Debar makes a socket of its own"
            ),
            Self::Failed { step, error } => write!(formatter, "cannot {step}: {error}"),
        }
    }
}

impl std::error::Error for ListenerError {}

#[derive(Debug)]
pub enum ConnectionError {
    DeadlinePassed,
    ClientGone,
    Failed(io::Error),
}

impl fmt::Display for ConnectionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DeadlinePassed => write!(formatter, "the client's deadline passed"),
            Self::ClientGone => write!(formatter, "the client has gone"),
            Self::Failed(error) => write!(formatter, "the connection failed: {error}"),
        }
    }
}

impl std::error::Error for ConnectionError {}

#[derive(Debug)]
pub enum DescriptorError {
    NotLocal,
    NoDescriptor,
    SeveralDescriptors { count: usize },
    MoreDescriptorsThanFit,
    ClientEnded,
    Connection(ConnectionError),
}

impl fmt::Display for DescriptorError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotLocal => write!(
                formatter,
                "a descriptor can be received only on a local connection"
            ),
            Self::NoDescriptor => write!(formatter, "the byte arrived carrying no descriptor"),
            Self::SeveralDescriptors { count } => write!(
                formatter,
                "the byte arrived carrying {count} descriptors, not one"
            ),
            Self::MoreDescriptorsThanFit => write!(
                formatter,
                "the byte arrived carrying more descriptors than are taken"
            ),
            Self::ClientEnded => write!(formatter, "the client ended before sending a descriptor"),
            Self::Connection(error) => error.fmt(formatter),
        }
    }
}

impl std::error::Error for DescriptorError {}

#[derive(Debug)]
pub struct ReceivedDescriptor(OwnedFd);

impl AsFd for ReceivedDescriptor {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.0.as_fd()
    }
}

#[derive(Debug)]
pub struct Listener(ListeningSocket);

#[derive(Debug)]
enum ListeningSocket {
    Network {
        listener: TcpListener,
        address: SocketAddr,
    },
    Local(UnixListener),
}

impl Listener {
    pub fn on_network(address: SocketAddr, backlog: NonZeroU32) -> Result<Self, ListenerError> {
        let raw_address = SocketAddress::of_network(address)
            .ok_or_else(|| failed(ListenerStep::Bind)(io::ErrorKind::InvalidInput.into()))?;
        let socket = socket_setup::new_stream_socket(raw_address.family())
            .map_err(failed(ListenerStep::Create))?;
        socket_setup::turn_on(socket.as_fd(), libc::SOL_SOCKET, libc::SO_REUSEADDR)
            .map_err(failed(ListenerStep::Configure))?;
        if address.is_ipv6() {
            socket_setup::turn_on(socket.as_fd(), libc::IPPROTO_IPV6, libc::IPV6_V6ONLY)
                .map_err(failed(ListenerStep::Configure))?;
        }
        socket_setup::bind_to(socket.as_fd(), &raw_address).map_err(failed(ListenerStep::Bind))?;
        socket_setup::start_listening(socket.as_fd(), backlog_number(backlog))
            .map_err(failed(ListenerStep::Listen))?;
        Self::network_from(socket)
    }

    pub fn on_local_path(
        path: &Path,
        mode: SocketMode,
        backlog: NonZeroU32,
    ) -> Result<Self, ListenerError> {
        let raw_address =
            SocketAddress::of_path(path).ok_or_else(|| ListenerError::UnusablePath {
                path: path.to_path_buf(),
            })?;
        clear_a_left_socket(path)?;
        let socket = socket_setup::new_stream_socket(raw_address.family())
            .map_err(failed(ListenerStep::Create))?;
        socket_setup::bind_to(socket.as_fd(), &raw_address).map_err(failed(ListenerStep::Bind))?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode.0))
            .map_err(failed(ListenerStep::SetMode))?;
        socket_setup::start_listening(socket.as_fd(), backlog_number(backlog))
            .map_err(failed(ListenerStep::Listen))?;
        Ok(Self(ListeningSocket::Local(UnixListener::from(socket))))
    }

    pub fn passed_in() -> Result<Vec<Self>, ListenerError> {
        let numbers = passed_in::passed_descriptor_numbers(
            std::env::var_os(passed_in::LISTENING_PROCESS_VARIABLE).as_deref(),
            std::env::var_os(passed_in::PASSED_COUNT_VARIABLE).as_deref(),
            std::process::id(),
        )
        .map_err(
            |MalformedVariable(variable)| ListenerError::PassedVariableMalformed { variable },
        )?;
        if numbers.is_empty() {
            return Ok(Vec::new());
        }
        let owned = match passed_in::take_every_passed(numbers) {
            PassedDescriptors::Taken(owned) => owned?,
            PassedDescriptors::AlreadyTaken => return Ok(Vec::new()),
            PassedDescriptors::ASocketWasMadeFirst => {
                return Err(ListenerError::PassedAfterASocketWasMade);
            }
        };
        owned.into_iter().map(Self::passed).collect()
    }

    fn passed(socket: OwnedFd) -> Result<Self, ListenerError> {
        let descriptor = socket.as_raw_fd();
        let option = |name| {
            socket_setup::whole_number_option(descriptor, libc::SOL_SOCKET, name)
                .map_err(|_| ListenerError::PassedNotAListeningStreamSocket { descriptor })
        };
        if option(libc::SO_ACCEPTCONN)? == 0 || option(libc::SO_TYPE)? != libc::SOCK_STREAM {
            return Err(ListenerError::PassedNotAListeningStreamSocket { descriptor });
        }
        match option(libc::SO_DOMAIN)? {
            libc::AF_INET | libc::AF_INET6 => Self::network_from(socket),
            libc::AF_UNIX => Ok(Self(ListeningSocket::Local(UnixListener::from(socket)))),
            _ => Err(ListenerError::PassedOfAnotherFamily { descriptor }),
        }
    }

    fn network_from(socket: OwnedFd) -> Result<Self, ListenerError> {
        let listener = TcpListener::from(socket);
        let address = listener
            .local_addr()
            .map_err(failed(ListenerStep::Inspect))?;
        Ok(Self(ListeningSocket::Network { listener, address }))
    }

    #[must_use]
    pub fn network_address(&self) -> Option<SocketAddr> {
        match &self.0 {
            ListeningSocket::Network { address, .. } => Some(*address),
            ListeningSocket::Local(_) => None,
        }
    }

    pub fn accept(&self) -> Result<Connection, AcceptError> {
        loop {
            let accepted = match &self.0 {
                ListeningSocket::Network { listener, .. } => listener
                    .accept()
                    .map(|(stream, address)| Connection {
                        stream: ConnectedStream::Network(stream),
                        peer: Peer::Network(address),
                    })
                    .map_err(accept_failure),
                ListeningSocket::Local(listener) => listener
                    .accept()
                    .map_err(accept_failure)
                    .and_then(|(stream, _)| {
                        let peer = local_peer(&stream).map_err(AcceptFailure::Lost)?;
                        Ok(Connection {
                            stream: ConnectedStream::Local(stream),
                            peer: Peer::Local(peer),
                        })
                    }),
            };
            match accepted {
                Ok(connection) => return Ok(connection),
                Err(AcceptFailure::Interrupted) => {}
                Err(AcceptFailure::Lost(error)) => return Err(AcceptError::ConnectionLost(error)),
                Err(AcceptFailure::OutOfResources(error)) => {
                    return Err(AcceptError::OutOfResources(error));
                }
                Err(AcceptFailure::ListenerFailed(error)) => {
                    return Err(AcceptError::ListenerFailed(error));
                }
            }
        }
    }
}

#[derive(Debug)]
enum AcceptFailure {
    Interrupted,
    Lost(io::Error),
    OutOfResources(io::Error),
    ListenerFailed(io::Error),
}

fn accept_failure(error: io::Error) -> AcceptFailure {
    match error.raw_os_error() {
        Some(libc::EINTR) => AcceptFailure::Interrupted,
        Some(
            libc::ECONNABORTED
            | libc::EPROTO
            | libc::EPERM
            | libc::ENETDOWN
            | libc::ENETUNREACH
            | libc::ENONET
            | libc::EHOSTDOWN
            | libc::EHOSTUNREACH
            | libc::ENOPROTOOPT
            | libc::EOPNOTSUPP
            | libc::ETIMEDOUT,
        ) => AcceptFailure::Lost(error),
        Some(libc::EMFILE | libc::ENFILE | libc::ENOBUFS | libc::ENOMEM) => {
            AcceptFailure::OutOfResources(error)
        }
        _ => AcceptFailure::ListenerFailed(error),
    }
}

fn local_peer(stream: &UnixStream) -> io::Result<LocalPeer> {
    let credentials = peer_credentials::of_connected(stream.as_fd())?;
    let process =
        u32::try_from(credentials.pid).map_err(|_| io::Error::from(io::ErrorKind::InvalidData))?;
    Ok(LocalPeer {
        user: credentials.uid,
        group: credentials.gid,
        process: NonZeroU32::new(process).map(ProcessNumberForLogsOnly),
    })
}

fn clear_a_left_socket(path: &Path) -> Result<(), ListenerError> {
    let present = match std::fs::symlink_metadata(path) {
        Ok(present) => present,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(failed(ListenerStep::Inspect)(error)),
    };
    if !present.file_type().is_socket() {
        return Err(ListenerError::NotASocketAt {
            path: path.to_path_buf(),
        });
    }
    note_a_socket_made();
    match UnixStream::connect(path) {
        Ok(_) => Err(ListenerError::SomethingListensAt {
            path: path.to_path_buf(),
        }),
        Err(error) if error.kind() == io::ErrorKind::ConnectionRefused => {
            std::fs::remove_file(path).map_err(failed(ListenerStep::RemoveLeftSocket))
        }
        Err(error) => Err(failed(ListenerStep::Inspect)(error)),
    }
}

fn backlog_number(backlog: NonZeroU32) -> libc::c_int {
    libc::c_int::try_from(backlog.get()).unwrap_or(libc::c_int::MAX)
}

fn failed(step: ListenerStep) -> impl FnOnce(io::Error) -> ListenerError {
    move |error| ListenerError::Failed { step, error }
}

#[derive(Debug)]
pub struct Connection {
    stream: ConnectedStream,
    peer: Peer,
}

#[derive(Debug)]
enum ConnectedStream {
    Network(TcpStream),
    Local(UnixStream),
}

impl ConnectedStream {
    fn read_waiting_at_most(&mut self, into: &mut [u8], wait: Duration) -> io::Result<usize> {
        match self {
            Self::Network(stream) => {
                stream.set_read_timeout(Some(wait))?;
                stream.read(into)
            }
            Self::Local(stream) => {
                stream.set_read_timeout(Some(wait))?;
                stream.read(into)
            }
        }
    }

    fn write_waiting_at_most(&mut self, bytes: &[u8], wait: Duration) -> io::Result<usize> {
        match self {
            Self::Network(stream) => {
                stream.set_write_timeout(Some(wait))?;
                stream.write(bytes)
            }
            Self::Local(stream) => {
                stream.set_write_timeout(Some(wait))?;
                stream.write(bytes)
            }
        }
    }

    fn end_sending(&self) -> io::Result<()> {
        match self {
            Self::Network(stream) => stream.shutdown(Shutdown::Write),
            Self::Local(stream) => stream.shutdown(Shutdown::Write),
        }
    }
}

impl Connection {
    #[must_use]
    pub fn peer(&self) -> &Peer {
        &self.peer
    }

    pub fn read_before(
        &mut self,
        into: &mut [u8],
        deadline: Deadline,
    ) -> Result<usize, ConnectionError> {
        loop {
            let wait = deadline.wait_left();
            match self
                .stream
                .read_waiting_at_most(into, wait.unwrap_or(SHORTEST_WAIT).max(SHORTEST_WAIT))
            {
                Ok(read) => return Ok(read),
                Err(error) => after_a_failed_wait(error, wait.is_none(), deadline)?,
            }
        }
    }

    pub fn write_all_before(
        &mut self,
        bytes: &[u8],
        deadline: Deadline,
    ) -> Result<(), ConnectionError> {
        let mut unsent = bytes;
        while !unsent.is_empty() {
            let wait = deadline.wait_left();
            match self
                .stream
                .write_waiting_at_most(unsent, wait.unwrap_or(SHORTEST_WAIT).max(SHORTEST_WAIT))
            {
                Ok(0) => return Err(ConnectionError::ClientGone),
                Ok(sent) => unsent = unsent.get(sent..).unwrap_or_default(),
                Err(error) => after_a_failed_wait(error, wait.is_none(), deadline)?,
            }
        }
        Ok(())
    }

    pub fn close_gracefully(
        mut self,
        bounds: DiscardBounds,
    ) -> Result<ClosedAfter, ConnectionError> {
        match self.stream.end_sending().map_err(connection_error) {
            Ok(()) => {}
            Err(ConnectionError::ClientGone) => return Ok(ClosedAfter::ClientEnded),
            Err(error) => return Err(error),
        }
        let deadline = Deadline::after(bounds.time);
        let mut discarded: u64 = 0;
        let mut buffer = vec![0_u8; DISCARD_BUFFER_BYTES];
        loop {
            let room = usize::try_from(bounds.bytes.saturating_sub(discarded))
                .unwrap_or(usize::MAX)
                .min(buffer.len());
            let Some(into) = buffer.get_mut(..room).filter(|into| !into.is_empty()) else {
                return Ok(ClosedAfter::DiscardBytes);
            };
            match self.read_before(into, deadline) {
                Ok(0) | Err(ConnectionError::ClientGone) => return Ok(ClosedAfter::ClientEnded),
                Ok(read) => {
                    discarded = discarded.saturating_add(u64::try_from(read).unwrap_or(u64::MAX));
                }
                Err(ConnectionError::DeadlinePassed) => return Ok(ClosedAfter::DiscardTime),
                Err(error) => return Err(error),
            }
        }
    }

    pub fn receive_descriptor_before(
        &mut self,
        deadline: Deadline,
    ) -> Result<ReceivedDescriptor, DescriptorError> {
        let ConnectedStream::Local(stream) = &self.stream else {
            return Err(DescriptorError::NotLocal);
        };
        loop {
            let wait = deadline.wait_left();
            stream
                .set_read_timeout(Some(wait.unwrap_or(SHORTEST_WAIT).max(SHORTEST_WAIT)))
                .map_err(|error| DescriptorError::Connection(connection_error(error)))?;
            match descriptor_passing::receive_one_byte(stream.as_fd()) {
                Ok(OneByte::Ended) => return Err(DescriptorError::ClientEnded),
                Ok(OneByte::Arrived {
                    more_than_fit: true,
                    ..
                }) => return Err(DescriptorError::MoreDescriptorsThanFit),
                Ok(OneByte::Arrived {
                    mut descriptors,
                    more_than_fit: false,
                }) => {
                    return match (descriptors.pop(), descriptors.len()) {
                        (Some(descriptor), 0) => Ok(ReceivedDescriptor(descriptor)),
                        (None, _) => Err(DescriptorError::NoDescriptor),
                        (Some(_), others) => Err(DescriptorError::SeveralDescriptors {
                            count: others.saturating_add(1),
                        }),
                    };
                }
                Err(error) => after_a_failed_wait(error, wait.is_none(), deadline)
                    .map_err(DescriptorError::Connection)?,
            }
        }
    }
}

fn after_a_failed_wait(
    error: io::Error,
    deadline_had_passed: bool,
    deadline: Deadline,
) -> Result<(), ConnectionError> {
    match error.kind() {
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
            if deadline_had_passed || deadline.wait_left().is_none() =>
        {
            Err(ConnectionError::DeadlinePassed)
        }
        io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => Ok(()),
        _ => Err(connection_error(error)),
    }
}

fn connection_error(error: io::Error) -> ConnectionError {
    match error.kind() {
        io::ErrorKind::BrokenPipe
        | io::ErrorKind::ConnectionReset
        | io::ErrorKind::ConnectionAborted
        | io::ErrorKind::NotConnected => ConnectionError::ClientGone,
        _ => ConnectionError::Failed(error),
    }
}

#[cfg(test)]
mod tests {
    use super::{AcceptFailure, accept_failure};
    use std::io;

    fn classified(code: i32) -> AcceptFailure {
        accept_failure(io::Error::from_raw_os_error(code))
    }

    #[test]
    fn an_error_pending_on_one_connection_loses_only_that_connection() {
        for code in [
            libc::ECONNABORTED,
            libc::EPROTO,
            libc::ENETDOWN,
            libc::EHOSTUNREACH,
            libc::ENETUNREACH,
        ] {
            assert!(matches!(classified(code), AcceptFailure::Lost(_)), "{code}");
        }
    }

    #[test]
    fn running_out_of_descriptors_or_memory_is_a_shortage() {
        for code in [libc::EMFILE, libc::ENFILE, libc::ENOBUFS, libc::ENOMEM] {
            assert!(
                matches!(classified(code), AcceptFailure::OutOfResources(_)),
                "{code}"
            );
        }
    }

    #[test]
    fn an_interrupted_accept_is_tried_again_and_anything_else_ends_the_listener() {
        assert!(matches!(
            classified(libc::EINTR),
            AcceptFailure::Interrupted
        ));
        for code in [libc::EBADF, libc::EINVAL, libc::ENOTSOCK] {
            assert!(
                matches!(classified(code), AcceptFailure::ListenerFailed(_)),
                "{code}"
            );
        }
    }
}

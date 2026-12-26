#![cfg(target_os = "linux")]
#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

use std::fs::File;
use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::num::NonZeroU32;
use std::os::fd::{AsFd as _, OwnedFd};
use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _, PermissionsExt as _};
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use debar_platform::listener::{
    ClosedAfter, Connection, ConnectionError, Deadline, DescriptorError, DiscardBounds, Listener,
    ListenerError, NotTrustedBecause, Peer, ProcessNumberForLogsOnly, SocketMode,
};
use debar_platform::local_client::{LocalClient, LocalClientError};

const BACKLOG: NonZeroU32 = NonZeroU32::new(16).unwrap();
const SHORT_WAIT: Duration = Duration::from_millis(300);
const ENOUGH_TIME: Duration = Duration::from_secs(30);
const LOOPBACK_ANY_PORT: &str = "127.0.0.1:0";
const ANOTHER_USER: u32 = 54_321;
const LONGER_THAN_AN_ADDRESS: usize = 150;

fn scratch_directory(test: &str) -> PathBuf {
    let directory = std::env::temp_dir()
        .join(format!("debar-listener-tests-{}", std::process::id()))
        .join(test);
    let _ = std::fs::remove_dir_all(&directory);
    std::fs::create_dir_all(&directory).unwrap();
    directory
}

fn mode(bits: u32) -> SocketMode {
    SocketMode::new(bits).unwrap()
}

fn local_listener(path: &Path) -> Listener {
    Listener::on_local_path(path, mode(0o600), BACKLOG).unwrap()
}

fn network_listener() -> Listener {
    Listener::on_network(LOOPBACK_ANY_PORT.parse().unwrap(), BACKLOG).unwrap()
}

fn local_pair(test: &str) -> (Connection, UnixStream) {
    let path = scratch_directory(test).join("socket");
    let listener = local_listener(&path);
    let client = UnixStream::connect(&path).unwrap();
    (listener.accept().unwrap(), client)
}

fn network_pair() -> (Connection, TcpStream) {
    let listener = network_listener();
    let client = TcpStream::connect(listener.network_address().unwrap()).unwrap();
    (listener.accept().unwrap(), client)
}

fn soon() -> Deadline {
    Deadline::after(ENOUGH_TIME)
}

#[test]
#[cfg_attr(miri, ignore = "Miri cannot open a socket")]
fn a_unix_listeners_socket_has_exactly_the_mode_asked_for() {
    let requirement = "A Unix Listener's Socket Has Exactly The Mode Asked For";
    let directory = scratch_directory("mode");
    for bits in [0o600, 0o660, 0o666] {
        let path = directory.join(format!("socket-{bits:o}"));
        let listener = Listener::on_local_path(&path, mode(bits), BACKLOG).unwrap();
        let metadata = std::fs::symlink_metadata(&path).unwrap();
        assert!(metadata.file_type().is_socket());
        assert_eq!(
            metadata.permissions().mode() & 0o7777,
            bits,
            "{requirement}"
        );
        let mut client = UnixStream::connect(&path).unwrap();
        let mut connection = listener.accept().unwrap();
        client.write_all(b"x").unwrap();
        let mut byte = [0_u8; 1];
        assert_eq!(connection.read_before(&mut byte, soon()).unwrap(), 1);
    }
    assert!(SocketMode::new(0o1777).is_none());
}

fn refusal_of(directory: &Path) -> NotTrustedBecause {
    refusal_naming(directory, directory)
}

fn refusal_naming(directory: &Path, untrusted: &Path) -> NotTrustedBecause {
    match Listener::on_local_path(&directory.join("socket"), mode(0o600), BACKLOG) {
        Err(ListenerError::SocketDirectoryNotTrusted {
            directory: named,
            because,
        }) => {
            assert_eq!(named, untrusted);
            because
        }
        other => panic!("expected {} refused, got {other:?}", directory.display()),
    }
}

#[test]
#[cfg_attr(miri, ignore = "Miri cannot open a socket")]
fn a_unix_socket_is_made_only_in_a_directory_no_other_user_could_rearrange() {
    let requirement = "A Unix Socket Is Made Only In A Directory No Other User Could Rearrange";
    let directory = scratch_directory("trust");
    let set_mode = |path: &Path, bits| {
        std::fs::create_dir(path).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(bits)).unwrap();
    };

    let open_to_all = directory.join("open-to-all");
    set_mode(&open_to_all, 0o777);
    assert_eq!(
        refusal_of(&open_to_all),
        NotTrustedBecause::WritableByOthersWithoutStickyBit,
        "{requirement}"
    );

    let mine_inside = open_to_all.join("mine");
    set_mode(&mine_inside, 0o755);
    assert_eq!(
        refusal_naming(&mine_inside, &open_to_all),
        NotTrustedBecause::WritableByOthersWithoutStickyBit,
        "{requirement}"
    );

    std::env::set_current_dir(&mine_inside).unwrap();
    match Listener::on_local_path(Path::new("socket"), mode(0o600), BACKLOG) {
        Err(ListenerError::SocketDirectoryNotTrusted {
            directory: named,
            because: NotTrustedBecause::WritableByOthersWithoutStickyBit,
        }) => assert_eq!(named, open_to_all, "{requirement}"),
        other => panic!("{requirement}: expected the relative path refused, got {other:?}"),
    }

    let sticky = directory.join("sticky");
    set_mode(&sticky, 0o1777);
    assert_eq!(
        refusal_of(&sticky),
        NotTrustedBecause::WritableByOthers,
        "{requirement}"
    );
    let mine_under_sticky = sticky.join("mine");
    set_mode(&mine_under_sticky, 0o755);
    local_listener(&mine_under_sticky.join("socket"));

    let another_users = directory.join("another-users");
    set_mode(&another_users, 0o755);
    std::os::unix::fs::chown(&another_users, Some(ANOTHER_USER), None).unwrap();
    assert_eq!(
        refusal_of(&another_users),
        NotTrustedBecause::OwnedBy(ANOTHER_USER)
    );

    let through_a_link = directory.join("link");
    std::os::unix::fs::symlink(&sticky, &through_a_link).unwrap();
    assert_eq!(
        refusal_of(&through_a_link),
        NotTrustedBecause::ALinkInItsPath(through_a_link.clone())
    );

    let with_a_parent_step = sticky.join("..").join("sticky");
    assert_eq!(
        refusal_of(&with_a_parent_step),
        NotTrustedBecause::AParentStepInItsPath
    );
}

#[test]
#[cfg_attr(miri, ignore = "Miri cannot open a socket")]
fn a_unix_listener_replaces_only_a_socket_nobody_listens_on() {
    let requirement = "A Unix Listener Replaces Only A Socket Nobody Listens On";
    let directory = scratch_directory("replace");

    let left_behind = directory.join("left-behind");
    drop(UnixListener::bind(&left_behind).unwrap());
    assert!(std::fs::symlink_metadata(&left_behind).is_ok());
    let replacing = local_listener(&left_behind);
    let _client = UnixStream::connect(&left_behind).unwrap();
    replacing.accept().unwrap();

    let alive = directory.join("alive");
    let _still_listening = UnixListener::bind(&alive).unwrap();
    let identity = std::fs::symlink_metadata(&alive).unwrap().ino();
    match Listener::on_local_path(&alive, mode(0o600), BACKLOG) {
        Err(ListenerError::SomethingListensAt { path }) => assert_eq!(path, alive),
        other => panic!("{requirement}: expected the live socket refused, got {other:?}"),
    }
    assert_eq!(std::fs::symlink_metadata(&alive).unwrap().ino(), identity);

    let original = directory.join("full-original");
    let full = directory.join("full");
    let queue_of_one = Listener::on_local_path(&original, mode(0o600), NonZeroU32::MIN).unwrap();
    std::fs::hard_link(&original, &full).unwrap();
    let (connected, waiting_for_room) = std::sync::mpsc::channel();
    let clients_more_than_fit = 8;
    let connecting = thread::spawn({
        let original = original.clone();
        move || {
            (0..clients_more_than_fit)
                .map(|_| {
                    let client = UnixStream::connect(&original).unwrap();
                    connected.send(()).unwrap();
                    client
                })
                .collect::<Vec<_>>()
        }
    });
    while waiting_for_room.recv_timeout(SHORT_WAIT).is_ok() {}
    match Listener::on_local_path(&full, mode(0o600), BACKLOG) {
        Err(ListenerError::SomethingListensAt { path }) => assert_eq!(path, full),
        other => panic!("{requirement}: expected the full listener refused, got {other:?}"),
    }
    for _ in 0..clients_more_than_fit {
        queue_of_one.accept().unwrap();
    }
    connecting.join().unwrap();

    let shared = directory.join("shared");
    let first = local_listener(&shared);
    match Listener::on_local_path(&shared, mode(0o600), BACKLOG) {
        Err(ListenerError::SomethingListensAt { path }) => assert_eq!(path, shared),
        other => panic!("{requirement}: expected the second listener refused, got {other:?}"),
    }
    let _client = UnixStream::connect(&shared).unwrap();
    first.accept().unwrap();

    let file = directory.join("file");
    std::fs::write(&file, b"kept").unwrap();
    match Listener::on_local_path(&file, mode(0o600), BACKLOG) {
        Err(ListenerError::NotASocketAt { path }) => assert_eq!(path, file),
        other => panic!("expected the file refused, got {other:?}"),
    }
    assert_eq!(std::fs::read(&file).unwrap(), b"kept");
}

#[test]
#[cfg_attr(miri, ignore = "Miri cannot open a socket")]
fn a_tcp_listener_listens_again_at_once_on_the_port_a_closed_one_used() {
    let requirement = "A TCP Listener Listens Again At Once On The Port A Closed One Used";
    let listener = network_listener();
    let address = listener.network_address().unwrap();
    let mut client = TcpStream::connect(address).unwrap();
    let connection = listener.accept().unwrap();
    drop(connection);
    let mut rest = Vec::new();
    client.read_to_end(&mut rest).unwrap();
    drop(listener);
    let again = Listener::on_network(address, BACKLOG).unwrap();
    assert_eq!(again.network_address(), Some(address), "{requirement}");
}

#[test]
#[cfg_attr(miri, ignore = "Miri cannot open a socket")]
fn a_tcp_listener_listens_only_on_the_address_it_names() {
    let requirement = "A TCP Listener Listens Only On The Address It Names";
    let every_ipv6_address = Listener::on_network("[::]:0".parse().unwrap(), BACKLOG).unwrap();
    let port = every_ipv6_address.network_address().unwrap().port();
    let every_ipv4_address = Listener::on_network(SocketAddr::from(([0, 0, 0, 0], port)), BACKLOG)
        .unwrap_or_else(|error| {
            panic!("{requirement}: the IPv4 listener cannot share the port: {error}")
        });
    let client = TcpStream::connect(SocketAddr::from(([127, 0, 0, 1], port))).unwrap();
    let connection = every_ipv4_address.accept().unwrap();
    assert_eq!(
        connection.peer(),
        &Peer::Network(client.local_addr().unwrap()),
        "{requirement}"
    );
}

fn listener_gate_probe(shell_setup: &str, listen_pid: &str, listen_fds: &str) -> Command {
    let mut command = Command::new("/bin/sh");
    command.args([
        "-c",
        &format!(
            "{shell_setup}; LISTEN_PID={listen_pid} LISTEN_FDS={listen_fds} exec \"$0\" passed-in"
        ),
        env!("CARGO_BIN_EXE_listener-gate-probe"),
    ]);
    command
}

fn bound_listener(path: &Path) -> OwnedFd {
    OwnedFd::from(UnixListener::bind(path).unwrap())
}

fn first_line_from(path: &Path) -> String {
    let mut client = UnixStream::connect(path).unwrap();
    client.set_read_timeout(Some(ENOUGH_TIME)).unwrap();
    let mut line = String::new();
    client.read_to_string(&mut line).unwrap();
    line
}

#[test]
#[cfg_attr(miri, ignore = "Miri cannot start a process")]
fn a_listener_passed_in_by_the_service_manager_is_used_as_it_is() {
    let requirement = "A Listener Passed In By The Service Manager Is Used As It Is";
    let directory = scratch_directory("passed-in");
    let first = directory.join("first");
    let second = directory.join("second");
    let probe = listener_gate_probe("exec 3<&0 4<&1 0</dev/null 1>&2", "$$", "2")
        .stdin(Stdio::from(bound_listener(&first)))
        .stdout(Stdio::from(bound_listener(&second)))
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    assert_eq!(first_line_from(&first), "accepted by passed listener 0\n");
    assert_eq!(first_line_from(&second), "accepted by passed listener 1\n");
    let end = probe.wait_with_output().unwrap();
    let report = String::from_utf8_lossy(&end.stderr).into_owned();
    assert!(end.status.success(), "{report}");
    assert!(report.contains("taken 2"), "{report}");
    assert!(report.contains("taken again 0"), "{requirement}: {report}");

    let for_another = listener_gate_probe("exec 3<&0 0</dev/null", "1", "1")
        .stdin(Stdio::from(bound_listener(&directory.join("another"))))
        .output()
        .unwrap();
    let report = String::from_utf8_lossy(&for_another.stderr).into_owned();
    assert!(for_another.status.success(), "{report}");
    assert!(report.contains("taken 0"), "{report}");

    let not_listening = listener_gate_probe("exec 3<&0 4</dev/null 0</dev/null", "$$", "2")
        .stdin(Stdio::from(bound_listener(&directory.join("beside"))))
        .output()
        .unwrap();
    let report = String::from_utf8_lossy(&not_listening.stderr).into_owned();
    assert!(!not_listening.status.success(), "{report}");
    assert!(report.contains("passed descriptor 4"), "{report}");
    assert!(
        report.contains("descriptor 3 open: false"),
        "{requirement}: {report}"
    );
    assert!(
        report.contains("descriptor 4 open: true"),
        "{requirement}: {report}"
    );
    assert!(
        report.contains("asked again: the passed listeners were refused"),
        "{requirement}: {report}"
    );

    let quiet = directory.join("quiet");
    let not_blocking = UnixListener::bind(&quiet).unwrap();
    not_blocking.set_nonblocking(true).unwrap();
    let mut probe = listener_gate_probe("exec 3<&0 0</dev/null 1>&2", "$$", "1")
        .stdin(Stdio::from(OwnedFd::from(not_blocking)))
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut reports = BufReader::new(probe.stderr.take().unwrap());
    let mut taken = String::new();
    reports.read_line(&mut taken).unwrap();
    assert_eq!(taken, "taken 1\n");
    assert_eq!(
        first_line_from(&quiet),
        "accepted by passed listener 0\n",
        "{requirement}"
    );
    let mut rest = String::new();
    reports.read_to_string(&mut rest).unwrap();
    assert!(probe.wait().unwrap().success(), "{rest}");

    let after_a_socket = Command::new("/bin/sh")
        .args([
            "-c",
            "exec 3<&0 0</dev/null; LISTEN_PID=$$ LISTEN_FDS=1 exec \"$0\" passed-in-after-a-socket",
            env!("CARGO_BIN_EXE_listener-gate-probe"),
        ])
        .stdin(Stdio::from(bound_listener(&directory.join("after"))))
        .output()
        .unwrap();
    let report = String::from_utf8_lossy(&after_a_socket.stderr).into_owned();
    assert!(
        report.contains("only before Debar makes a socket of its own"),
        "{requirement}: {report}"
    );
}

#[test]
#[cfg_attr(miri, ignore = "Miri cannot open a socket")]
fn a_wait_for_a_client_ends_at_its_deadline() {
    let requirement = "A Wait For A Client Ends At Its Deadline";
    let (mut connection, mut client) = local_pair("deadline");
    let started = Instant::now();
    let mut buffer = [0_u8; 16];
    assert!(matches!(
        connection.read_before(&mut buffer, Deadline::after(SHORT_WAIT)),
        Err(ConnectionError::DeadlinePassed)
    ));
    let waited = started.elapsed();
    assert!(waited >= SHORT_WAIT, "{requirement}: {waited:?}");
    assert!(waited < ENOUGH_TIME, "{waited:?}");

    client.write_all(b"waiting").unwrap();
    let passed = Deadline::after(Duration::ZERO);
    assert_eq!(connection.read_before(&mut buffer, passed).unwrap(), 7);
    assert_eq!(&buffer[..7], b"waiting");
    assert!(matches!(
        connection.read_before(&mut buffer, passed),
        Err(ConnectionError::DeadlinePassed)
    ));

    let started = Instant::now();
    let reply_too_large_to_buffer = vec![0_u8; 64 * 1024 * 1024];
    assert!(matches!(
        connection.write_all_before(&reply_too_large_to_buffer, Deadline::after(SHORT_WAIT)),
        Err(ConnectionError::DeadlinePassed)
    ));
    let waited = started.elapsed();
    assert!(waited >= SHORT_WAIT, "{waited:?}");
    assert!(waited < ENOUGH_TIME, "{waited:?}");

    let (mut connection, mut client) = local_pair("slow-reader");
    let reading_a_byte_at_a_time = thread::spawn(move || {
        let mut byte = [0_u8; 1];
        while client.read(&mut byte).is_ok_and(|read| read > 0) {}
    });
    let started = Instant::now();
    assert!(
        matches!(
            connection.write_all_before(&reply_too_large_to_buffer, Deadline::after(SHORT_WAIT)),
            Err(ConnectionError::DeadlinePassed)
        ),
        "{requirement}"
    );
    let waited = started.elapsed();
    assert!(waited < ENOUGH_TIME, "{requirement}: {waited:?}");
    drop(connection);
    reading_a_byte_at_a_time.join().unwrap();

    let (mut connection, client) = network_pair();
    drop(client);
    let chunk = vec![0_u8; 1024 * 1024];
    let gone = loop {
        match connection.write_all_before(&chunk, soon()) {
            Ok(()) => {}
            Err(error) => break error,
        }
    };
    assert!(matches!(gone, ConnectionError::ClientGone), "{gone:?}");
}

fn bounds(time: Duration, bytes: u64) -> DiscardBounds {
    DiscardBounds { time, bytes }
}

#[test]
#[cfg_attr(miri, ignore = "Miri cannot open a socket")]
fn a_reply_sent_before_the_request_ends_reaches_a_client_that_stops_sending_within_the_discard_bounds()
 {
    let requirement = "A Reply Sent Before The Request Ends Reaches A Client That Stops Sending Within The Discard Bounds";
    let (mut connection, mut client) = network_pair();
    client.write_all(&vec![7_u8; 32 * 1024]).unwrap();
    let mut head = [0_u8; 10];
    connection.read_before(&mut head, soon()).unwrap();
    connection.write_all_before(b"refused", soon()).unwrap();
    let closing = thread::spawn(move || connection.close_gracefully(bounds(ENOUGH_TIME, 1 << 20)));
    client.write_all(&vec![7_u8; 32 * 1024]).unwrap();
    client.shutdown(Shutdown::Write).unwrap();
    let mut reply = Vec::new();
    client.read_to_end(&mut reply).unwrap();
    assert_eq!(reply, b"refused", "{requirement}");
    assert_eq!(closing.join().unwrap().unwrap(), ClosedAfter::ClientEnded);

    let (connection, mut client) = network_pair();
    let sending = thread::spawn(move || {
        let chunk = vec![7_u8; 64 * 1024];
        while client.write_all(&chunk).is_ok() {}
    });
    assert_eq!(
        connection
            .close_gracefully(bounds(ENOUGH_TIME, 1 << 20))
            .unwrap(),
        ClosedAfter::DiscardBytes
    );
    sending.join().unwrap();

    let (connection, mut client) = network_pair();
    let sending = thread::spawn(move || {
        let chunk = vec![7_u8; 64 * 1024];
        while client.write_all(&chunk).is_ok() {}
    });
    let started = Instant::now();
    assert_eq!(
        connection
            .close_gracefully(bounds(SHORT_WAIT, u64::MAX))
            .unwrap(),
        ClosedAfter::DiscardTime,
        "{requirement}"
    );
    assert!(started.elapsed() < ENOUGH_TIME);
    sending.join().unwrap();

    let (connection, _silent_client) = network_pair();
    let started = Instant::now();
    assert_eq!(
        connection
            .close_gracefully(bounds(SHORT_WAIT, 1 << 20))
            .unwrap(),
        ClosedAfter::DiscardTime
    );
    let waited = started.elapsed();
    assert!(waited >= SHORT_WAIT, "{waited:?}");
    assert!(waited < ENOUGH_TIME, "{waited:?}");
}

#[test]
#[cfg_attr(miri, ignore = "Miri cannot open a socket")]
fn a_client_is_known_by_its_address_or_by_its_user_group_and_process() {
    let requirement = "A Client Is Known By Its Address, Or By Its User, Group And Process";
    let (connection, client) = network_pair();
    assert_eq!(
        connection.peer(),
        &Peer::Network(client.local_addr().unwrap()),
        "{requirement}"
    );

    let directory = scratch_directory("peer");
    let (connection, _client) = local_pair("peer-local");
    let made_by_this_process = directory.join("owned");
    std::fs::write(&made_by_this_process, b"").unwrap();
    let owner = std::fs::metadata(&made_by_this_process).unwrap();
    match connection.peer() {
        Peer::Local(local) => {
            assert_eq!(local.user, owner.uid());
            assert_eq!(
                local.process.map(ProcessNumberForLogsOnly::as_logged),
                Some(std::process::id())
            );
            let groups = std::fs::read_to_string("/proc/self/status").unwrap();
            let effective_group = groups
                .lines()
                .find_map(|line| line.strip_prefix("Gid:"))
                .and_then(|ids| ids.split_whitespace().nth(1))
                .unwrap();
            assert_eq!(local.group.to_string(), effective_group);
        }
        Peer::Network(address) => panic!("a local client known by an address: {address}"),
    }
}

fn pipe_write_end_reaches_its_read_end(read_end: &mut std::io::PipeReader) -> bool {
    let mut byte = [0_u8; 1];
    read_end.read(&mut byte).unwrap() == 1
}

#[test]
#[cfg_attr(miri, ignore = "Miri cannot open a socket")]
fn a_descriptor_is_received_with_exactly_one_byte_and_no_other_descriptor_sent_is_kept_open() {
    let requirement =
        "A Descriptor Is Received With Exactly One Byte, And No Other Descriptor Sent Is Kept Open";
    let path = scratch_directory("descriptor").join("socket");
    let listener = local_listener(&path);

    let (mut read_end, write_end) = std::io::pipe().unwrap();
    let client = LocalClient::connect(&path).unwrap();
    let mut connection = listener.accept().unwrap();
    client.send_with_one_byte(&[write_end.as_fd()]).unwrap();
    drop(write_end);
    let received = connection.receive_descriptor_before(soon()).unwrap();
    let mut through_it = File::from(received.as_fd().try_clone_to_owned().unwrap());
    drop(received);
    through_it.write_all(b"x").unwrap();
    drop(through_it);
    assert!(pipe_write_end_reaches_its_read_end(&mut read_end));
    assert!(!pipe_write_end_reaches_its_read_end(&mut read_end));

    client.send_with_one_byte(&[]).unwrap();
    assert!(
        matches!(
            connection.receive_descriptor_before(soon()),
            Err(DescriptorError::NoDescriptor)
        ),
        "{requirement}"
    );

    let (mut first_read, first_write) = std::io::pipe().unwrap();
    let (mut second_read, second_write) = std::io::pipe().unwrap();
    client
        .send_with_one_byte(&[first_write.as_fd(), second_write.as_fd()])
        .unwrap();
    drop((first_write, second_write));
    assert!(matches!(
        connection.receive_descriptor_before(soon()),
        Err(DescriptorError::SeveralDescriptors { count: 2 })
    ));
    assert!(!pipe_write_end_reaches_its_read_end(&mut first_read));
    assert!(!pipe_write_end_reaches_its_read_end(&mut second_read));

    let (mut connection, _client) = network_pair();
    assert!(matches!(
        connection.receive_descriptor_before(soon()),
        Err(DescriptorError::NotLocal)
    ));
}

#[test]
#[cfg_attr(miri, ignore = "Miri cannot start a process")]
fn a_descriptor_is_sent_only_to_a_socket_this_user_or_the_administrator_answers() {
    a_socket_another_user_answers_is_refused_whoever_owns_its_folder("theirs", |_| {});
    a_socket_another_user_answers_is_refused_whoever_owns_its_folder("taken-back", |folder| {
        std::os::unix::fs::chown(folder, Some(effective_user()), None).unwrap();
    });
    a_socket_is_reached_through_the_folder_held_and_not_by_a_path_too_long_for_an_address();
}

fn effective_user() -> u32 {
    std::fs::metadata("/proc/self").unwrap().uid()
}

fn a_socket_is_reached_through_the_folder_held_and_not_by_a_path_too_long_for_an_address() {
    let folder = scratch_directory("held-folder").join("f".repeat(LONGER_THAN_AN_ADDRESS));
    std::fs::create_dir(&folder).unwrap();
    std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o755)).unwrap();
    let path = folder.join("socket");
    let _listening = local_listener(&path);
    if let Err(refused) = LocalClient::connect(&path) {
        panic!("a socket in a folder with a long path was not reached: {refused}");
    }
}

fn a_socket_another_user_answers_is_refused_whoever_owns_its_folder(
    name: &str,
    once_answering: impl Fn(&Path),
) {
    let requirement =
        "A Descriptor Is Sent Only To A Socket This User Or The Administrator Answers";
    let directory = scratch_directory("answered-by-another");
    let theirs = directory.join(name);
    std::fs::create_dir(&theirs).unwrap();
    std::os::unix::fs::chown(&theirs, Some(ANOTHER_USER), Some(ANOTHER_USER)).unwrap();
    let socket = theirs.join("socket");
    let mut server = Command::new(env!("CARGO_BIN_EXE_listener-gate-probe"))
        .args(["accept-one-on", socket.to_str().unwrap()])
        .uid(ANOTHER_USER)
        .gid(ANOTHER_USER)
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut reports = BufReader::new(server.stderr.take().unwrap());
    let mut listening = String::new();
    reports.read_line(&mut listening).unwrap();
    assert_eq!(listening, "listening\n");
    once_answering(&theirs);
    match LocalClient::connect(&socket) {
        Err(LocalClientError::AnsweredByAnotherUser { user }) => {
            assert_eq!(user, ANOTHER_USER, "{requirement}");
        }
        Ok(_) => panic!("{requirement}: a socket another user answers was accepted"),
        Err(other) => panic!("{requirement}: {other}"),
    }
    let mut rest = String::new();
    reports.read_to_string(&mut rest).unwrap();
    assert!(server.wait().unwrap().success(), "{rest}");
}

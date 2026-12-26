#![forbid(unsafe_code)]

use std::process::ExitCode;

use debar_platform::standard_streams::say_if_anyone_listens;

const NOT_UNDERSTOOD: u8 = 2;

#[cfg(target_os = "linux")]
fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let outcome = match arguments
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["passed-in"] => linux::accept_on_each_passed_listener(),
        ["passed-in-after-a-socket"] => linux::take_passed_after_making_a_socket(),
        ["accept-out-of-descriptors"] => linux::accept_with_no_descriptor_left(),
        ["listen-on", path] => linux::listen_on(path),
        ["accept-one-on", path] => linux::accept_one_on(path),
        _ => return ExitCode::from(NOT_UNDERSTOOD),
    };
    match outcome {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            say_if_anyone_listens(&error);
            linux::report_which_passed_descriptors_are_open();
            ExitCode::FAILURE
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn main() -> ExitCode {
    ExitCode::from(NOT_UNDERSTOOD)
}

#[cfg(target_os = "linux")]
mod linux {
    use std::fs::File;
    use std::net::TcpStream;
    use std::num::NonZeroU32;
    use std::path::Path;
    use std::time::Duration;

    use debar_platform::listener::{AcceptError, Deadline, Listener, SocketMode};
    use debar_platform::standard_streams::say_if_anyone_listens;

    const REPLY_TIME: Duration = Duration::from_secs(30);
    const BACKLOG: NonZeroU32 = NonZeroU32::new(4).unwrap();
    const PASSED_DESCRIPTORS_REPORTED: [i32; 2] = [3, 4];

    pub(super) fn accept_on_each_passed_listener() -> Result<(), String> {
        let listeners = Listener::passed_in().map_err(|error| error.to_string())?;
        say_if_anyone_listens(&format!("taken {}", listeners.len()));
        for (index, listener) in listeners.iter().enumerate() {
            let mut connection = listener.accept().map_err(|error| error.to_string())?;
            let greeting = format!("accepted by passed listener {index}\n");
            connection
                .write_all_before(greeting.as_bytes(), Deadline::after(REPLY_TIME))
                .map_err(|error| error.to_string())?;
        }
        let again = Listener::passed_in().map_err(|error| error.to_string())?;
        say_if_anyone_listens(&format!("taken again {}", again.len()));
        Ok(())
    }

    pub(super) fn take_passed_after_making_a_socket() -> Result<(), String> {
        let _own = Listener::on_network(([127, 0, 0, 1], 0).into(), BACKLOG)
            .map_err(|error| error.to_string())?;
        let passed = Listener::passed_in().map_err(|error| error.to_string())?;
        Err(format!("took {} passed listeners", passed.len()))
    }

    pub(super) fn accept_with_no_descriptor_left() -> Result<(), String> {
        let listener = Listener::on_network(([127, 0, 0, 1], 0).into(), BACKLOG)
            .map_err(|error| error.to_string())?;
        let address = listener.network_address().ok_or("no address")?;
        let _first = TcpStream::connect(address).map_err(|error| error.to_string())?;
        let mut filling = Vec::new();
        while let Ok(file) = File::open("/dev/null") {
            filling.push(file);
        }
        match listener.accept() {
            Err(AcceptError::OutOfResources(_)) => say_if_anyone_listens("out of resources"),
            Err(other) => return Err(format!("expected out of resources, got {other}")),
            Ok(_) => return Err("accepted with no descriptor left".to_owned()),
        }
        drop(filling);
        listener.accept().map_err(|error| error.to_string())?;
        say_if_anyone_listens("accepted once descriptors were free");
        Ok(())
    }

    pub(super) fn listen_on(path: &str) -> Result<(), String> {
        let mode = SocketMode::new(0o600).ok_or("no mode")?;
        Listener::on_local_path(Path::new(path), mode, BACKLOG)
            .map(drop)
            .map_err(|error| error.to_string())
    }

    pub(super) fn accept_one_on(path: &str) -> Result<(), String> {
        let mode = SocketMode::new(0o666).ok_or("no mode")?;
        let listener = Listener::on_local_path(Path::new(path), mode, BACKLOG)
            .map_err(|error| error.to_string())?;
        say_if_anyone_listens("listening");
        listener
            .accept()
            .map(drop)
            .map_err(|error| error.to_string())
    }

    pub(super) fn report_which_passed_descriptors_are_open() {
        match Listener::passed_in() {
            Ok(again) => say_if_anyone_listens(&format!("asked again: took {}", again.len())),
            Err(error) => say_if_anyone_listens(&format!("asked again: {error}")),
        }
        for descriptor in PASSED_DESCRIPTORS_REPORTED {
            let open = Path::new(&format!("/proc/self/fd/{descriptor}"))
                .symlink_metadata()
                .is_ok();
            say_if_anyone_listens(&format!("descriptor {descriptor} open: {open}"));
        }
    }
}

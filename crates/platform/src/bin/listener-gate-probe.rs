#![forbid(unsafe_code)]

use std::process::ExitCode;

const NOT_UNDERSTOOD: u8 = 2;

#[cfg(target_os = "linux")]
fn main() -> ExitCode {
    use std::time::Duration;

    use debar_platform::listener::{Deadline, Listener};

    const REPLY_TIME: Duration = Duration::from_secs(30);

    let arguments: Vec<String> = std::env::args().skip(1).collect();
    if arguments != ["passed-in"] {
        return ExitCode::from(NOT_UNDERSTOOD);
    }
    let accepted_on_each = || -> Result<(), String> {
        let listeners = Listener::passed_in().map_err(|error| error.to_string())?;
        eprintln!("taken {}", listeners.len());
        for (index, listener) in listeners.iter().enumerate() {
            let mut connection = listener.accept().map_err(|error| error.to_string())?;
            let greeting = format!("accepted by passed listener {index}\n");
            connection
                .write_all_before(greeting.as_bytes(), Deadline::after(REPLY_TIME))
                .map_err(|error| error.to_string())?;
        }
        let again = Listener::passed_in().map_err(|error| error.to_string())?;
        eprintln!("taken again {}", again.len());
        Ok(())
    };
    match accepted_on_each() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn main() -> ExitCode {
    ExitCode::from(NOT_UNDERSTOOD)
}

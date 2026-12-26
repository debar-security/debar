use std::fs::File;
use std::io::{self, IsTerminal as _, Write as _};
use std::os::fd::AsFd as _;

pub fn say_if_anyone_listens(message: &str) {
    let _ = io::stderr().write_all(format!("{message}\n").as_bytes());
}

pub struct StandardOutput(io::Result<File>);

#[must_use]
pub fn standard_output() -> StandardOutput {
    StandardOutput(io::stdout().as_fd().try_clone_to_owned().map(File::from))
}

impl StandardOutput {
    pub fn write(&mut self, text: &str) -> io::Result<()> {
        match &mut self.0 {
            Ok(output) => output.write_all(text.as_bytes()),
            Err(reason) => Err(io::Error::new(reason.kind(), reason.to_string())),
        }
    }

    #[must_use]
    pub fn is_terminal(&self) -> bool {
        self.0.as_ref().is_ok_and(File::is_terminal)
    }
}

use std::io;
use std::process::ExitCode;

use debar_platform::standard_streams as gate;
use serde_json::{Value, json};

pub const RESULTS_UNWRITABLE: u8 = 5;

pub fn say(message: &str) {
    gate::say_if_anyone_listens(message);
}

pub fn say_the_results_are_unwritable(reason: &io::Error) {
    say(&format!("debar: cannot write the results: {reason}"));
}

pub fn ended_with_results(results: &str, code: ExitCode) -> ExitCode {
    match StandardOutput::of_this_process().write(results) {
        Ok(()) => code,
        Err(reason) => {
            say_the_results_are_unwritable(&reason);
            ExitCode::from(RESULTS_UNWRITABLE)
        }
    }
}

#[must_use]
pub fn exit_codes_json(commands: &[(String, Vec<(u8, &str)>)]) -> String {
    let commands: Vec<Value> = commands
        .iter()
        .map(|(command, exit_codes)| {
            let codes: Vec<Value> = exit_codes
                .iter()
                .map(|(code, meaning)| json!({ "code": code, "meaning": meaning }))
                .collect();
            json!({ "command": command, "exit_codes": codes })
        })
        .collect();
    let mut document = json!({ "commands": commands }).to_string();
    document.push('\n');
    document
}

pub struct StandardOutput(gate::StandardOutput);

impl StandardOutput {
    #[must_use]
    pub fn of_this_process() -> Self {
        Self(gate::standard_output())
    }

    pub fn write(&mut self, text: &str) -> io::Result<()> {
        self.0.write(text)
    }

    #[must_use]
    pub fn is_terminal(&self) -> bool {
        self.0.is_terminal()
    }
}

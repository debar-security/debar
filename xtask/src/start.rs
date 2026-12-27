use std::process::Command;

const OF_THE_PACKAGE_A_PROCESS_BELONGS_TO: [&str; 2] = ["CARGO_PKG_", "CARGO_MANIFEST_"];

#[must_use]
pub fn program(name: &str) -> Command {
    let mut command = Command::new(name);
    for (variable, _) in std::env::vars_os() {
        if variable.to_str().is_some_and(|variable| {
            OF_THE_PACKAGE_A_PROCESS_BELONGS_TO
                .iter()
                .any(|of_a_package| variable.starts_with(of_a_package))
        }) {
            command.env_remove(variable);
        }
    }
    command
}

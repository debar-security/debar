use std::ffi::OsString;

#[must_use]
pub fn arguments() -> Vec<OsString> {
    std::env::args_os().skip(1).collect()
}

#[must_use]
pub fn environment_variables() -> Vec<(OsString, OsString)> {
    std::env::vars_os().collect()
}

#[must_use]
pub fn environment_variable(name: &str) -> Option<OsString> {
    std::env::var_os(name)
}

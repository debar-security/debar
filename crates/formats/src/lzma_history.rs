use std::io::{Error, ErrorKind};

const BEYOND_THE_WINDOW: &str = "dist overflow";

pub fn refers_back_beyond_the_window(error: &Error) -> bool {
    error.kind() == ErrorKind::Other && error.to_string() == BEYOND_THE_WINDOW
}

#![forbid(unsafe_code)]

use std::path::Path;
use std::process::ExitCode;

use debar_compiler::{
    CertificateDatesRule, CompileRules, DatabaseValidityMoment, ExpiredCertificates,
    ProgramProofBounds, UnsupportedSignatures, account_report, compile_directories,
};
use debar_platform::command_line::arguments;

const USAGE: &str = "usage: compile-at-a-stated-moment SECONDS DATABASES refuse|allow\n  Compiles the folder DATABASES as debar-compiler does, with SECONDS since\n  1970-01-01T00:00:00Z in place of the clock's time, and prints the account.";

fn main() -> ExitCode {
    match compile() {
        Ok(account) => {
            println!("{account}");
            ExitCode::SUCCESS
        }
        Err(reason) => {
            eprintln!("{reason}");
            ExitCode::FAILURE
        }
    }
}

fn compile() -> Result<String, String> {
    let words = arguments();
    let [seconds, databases, expired] = words.as_slice() else {
        return Err(USAGE.to_owned());
    };
    let seconds_since_the_epoch = seconds
        .to_str()
        .and_then(|seconds| seconds.parse().ok())
        .ok_or(USAGE)?;
    let expired = match expired.to_str() {
        Some("allow") => ExpiredCertificates::Allow,
        Some("refuse") => ExpiredCertificates::Refuse,
        _ => return Err(USAGE.to_owned()),
    };
    let rules = CompileRules {
        proof_bounds: ProgramProofBounds::DEFAULT,
        unsupported: UnsupportedSignatures::Refuse,
        dates: CertificateDatesRule {
            moment: DatabaseValidityMoment {
                seconds_since_the_epoch,
            },
            expired,
        },
    };
    let compilation =
        compile_directories(&[Path::new(databases)], rules).map_err(|error| error.to_string())?;
    account_report(&compilation.account, &compilation.image)
        .map(|account| account.to_string())
        .map_err(|error| error.to_string())
}

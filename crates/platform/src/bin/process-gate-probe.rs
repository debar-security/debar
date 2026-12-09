#![forbid(unsafe_code)]

use std::io::Write as _;
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::time::Duration;

use debar_platform::process::{
    ScannerReach, confine_this_process, confine_this_scanner, confinement_in_force,
    hide_the_confinement_filters_from_this_process, limit_each_file_this_process_writes,
    limit_this_process_memory,
};

const NOT_UNDERSTOOD: u8 = 2;
const SETUP_FAILED: u8 = 1;
const SHELL: &str = "/bin/sh";
const REFUSED_AS_NOT_PERMITTED: &str = "Operation not permitted";

enum ProbeError {
    NotUnderstood,
    Setup { step: &'static str, cause: String },
}

fn setup<E: std::fmt::Display>(step: &'static str) -> impl FnOnce(E) -> ProbeError {
    move |cause| ProbeError::Setup {
        step,
        cause: cause.to_string(),
    }
}

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let words: Vec<&str> = arguments.iter().map(String::as_str).collect();
    match probe(&words) {
        Ok(code) => code,
        Err(ProbeError::NotUnderstood) => ExitCode::from(NOT_UNDERSTOOD),
        Err(ProbeError::Setup { step, cause }) => {
            report(&format!("cannot {step}: {cause}"));
            ExitCode::from(SETUP_FAILED)
        }
    }
}

fn number<T: std::str::FromStr>(word: &str) -> Result<T, ProbeError> {
    word.parse().map_err(|_| ProbeError::NotUnderstood)
}

fn probe(words: &[&str]) -> Result<ExitCode, ProbeError> {
    match words {
        ["exit", code] => Ok(ExitCode::from(number::<u8>(code)?)),
        ["abort"] => std::process::abort(),
        ["leave-a-writer"] => {
            let descendant = sleeper().spawn().map_err(setup("start a descendant"))?;
            report(&format!("descendant {}", descendant.id()));
            Ok(ExitCode::SUCCESS)
        }
        ["leave-a-writer-and-wait"] => {
            let descendant = sleeper().spawn().map_err(setup("start a descendant"))?;
            report(&format!("descendant {}", descendant.id()));
            loop {
                std::thread::sleep(Duration::from_secs(60));
            }
        }
        ["start-a-session", setsid] => {
            helper(setsid, "start a session")?;
            let started = Command::new(setsid)
                .arg("/bin/true")
                .output()
                .map_err(setup("start a session"))?;
            let refusal = String::from_utf8_lossy(&started.stderr);
            if started.status.success() {
                report("start a session: done");
            } else if refusal.contains(REFUSED_AS_NOT_PERMITTED) {
                report("start a session: refused");
            } else {
                return Err(ProbeError::Setup {
                    step: "start a session",
                    cause: refusal.trim_end().to_owned(),
                });
            }
            Ok(ExitCode::SUCCESS)
        }
        ["leave-the-group", sleep] => {
            helper(sleep, "leave the group")?;
            let mut descendant = Command::new(sleep);
            descendant.arg("600").process_group(0);
            if let Some(descendant) = attempt("leave the group", descendant.spawn())? {
                report(&format!("descendant {}", descendant.id()));
            }
            Ok(ExitCode::SUCCESS)
        }
        ["wait-forever"] => loop {
            std::thread::sleep(Duration::from_secs(60));
        },
        ["write-forever"] => loop {
            let _ = std::io::stderr().write_all(&[b'x'; 4096]);
        },
        ["write-error-output", bytes] => {
            let line = vec![b'x'; number(bytes)?];
            let _ = std::io::stderr().write_all(&line);
            Ok(ExitCode::SUCCESS)
        }
        ["report-inheritance"] => {
            report(&format!("environment {}", std::env::vars_os().count()));
            report(&format!("descriptors {}", open_descriptors()?.join(",")));
            Ok(ExitCode::SUCCESS)
        }
        ["allocate", limit, bytes] => {
            let limit = limit_this_process_memory(number(limit)?)
                .map_err(setup("limit this process's memory"))?;
            report(&format!("limit {limit:?}"));
            let mut held: Vec<u8> = Vec::new();
            let outcome = match held.try_reserve_exact(number(bytes)?) {
                Ok(()) => "allocated",
                Err(_) => "refused",
            };
            report(outcome);
            Ok(ExitCode::SUCCESS)
        }
        ["write-a-file", limit, bytes, path] => {
            let limit = limit_each_file_this_process_writes(number(limit)?)
                .map_err(setup("limit the files this process writes"))?;
            report(&format!("limit {limit:?}"));
            let content = vec![b'x'; number(bytes)?];
            let written =
                std::fs::File::create_new(path).and_then(|mut file| file.write_all(&content));
            report(match written {
                Ok(()) => "written",
                Err(error) if error.kind() == std::io::ErrorKind::FileTooLarge => "too large",
                Err(_) => "failed",
            });
            Ok(ExitCode::SUCCESS)
        }
        ["confined", reading, writing, outside] => {
            confined(Path::new(reading), Path::new(writing), Path::new(outside))
        }
        _ => confinement_probe(words),
    }
}

fn confinement_probe(words: &[&str]) -> Result<ExitCode, ProbeError> {
    match words {
        ["confined-scanner", image, copies, spill, named, outside] => confined_scanner(
            Path::new(image),
            Path::new(copies),
            Path::new(spill),
            Path::new(named),
            Path::new(outside),
        ),
        ["without-confinement-filters", program, arguments @ ..] => {
            hide_the_confinement_filters_from_this_process()
                .map_err(setup("hide the confinement filters"))?;
            let failed = Command::new(program).args(arguments).exec();
            Err(ProbeError::Setup {
                step: "start the program",
                cause: failed.to_string(),
            })
        }
        _ => Err(ProbeError::NotUnderstood),
    }
}

fn sleeper() -> Command {
    let mut command = Command::new("/bin/sleep");
    command.arg("600");
    command
}

fn confined(reading: &Path, writing: &Path, outside: &Path) -> Result<ExitCode, ProbeError> {
    helper(SHELL, "start a program")?;
    std::fs::File::create_new(writing.join("made")).map_err(setup("make a file to write"))?;
    let confinement =
        confine_this_process(&[reading], &[writing]).map_err(setup("confine this process"))?;
    report(&format!("confinement {confinement:?}"));
    attempt("read inside", std::fs::read(reading.join("given")))?;
    attempt(
        "write a file made before",
        written_into(&writing.join("made")),
    )?;
    attempt(
        "make a file inside",
        std::fs::File::create_new(writing.join("another")),
    )?;
    attempt("read outside", std::fs::read(outside))?;
    attempt(
        "write where only reading is allowed",
        written_into(&reading.join("given")),
    )?;
    attempt(
        "change a file's permissions",
        std::fs::set_permissions(
            writing.join("made"),
            std::os::unix::fs::PermissionsExt::from_mode(0o600),
        ),
    )?;
    attempt("truncate a file", std::fs::write(writing.join("made"), b""))?;
    attempt("open a socket", std::net::TcpListener::bind("127.0.0.1:0"))?;
    attempt(
        "start a program",
        Command::new(SHELL).arg("-c").arg("true").status(),
    )?;
    Ok(ExitCode::SUCCESS)
}

fn confined_scanner(
    image: &Path,
    copies: &Path,
    spill: &Path,
    named: &Path,
    outside: &Path,
) -> Result<ExitCode, ProbeError> {
    helper(SHELL, "start a program")?;
    let named = [named.to_path_buf()];
    let confinement = confine_this_scanner(&ScannerReach {
        image_directory: image,
        image_copy_directory: copies,
        spill_directory: spill,
        named: &named,
    })
    .map_err(setup("confine this scanner"))?;
    report(&format!("confinement {confinement:?}"));
    report(&format!("in force {:?}", confinement_in_force()));
    let [named] = named;
    attempt("read the path named", std::fs::read(&named))?;
    attempt("read the image", std::fs::read(image.join("image")))?;
    attempt("write the image", written_into(&image.join("image")))?;
    attempt(
        "make a file in the image's directory",
        std::fs::File::create_new(image.join("another")),
    )?;
    attempt(
        "make a file in the copy directory",
        std::fs::File::create_new(copies.join("copy")),
    )?;
    attempt(
        "make a directory in the spill directory",
        std::fs::create_dir(spill.join("private")),
    )?;
    attempt(
        "make a file in the spill directory",
        std::fs::File::create_new(spill.join("private").join("spilled")),
    )?;
    attempt(
        "remove a directory in the spill directory",
        std::fs::remove_file(spill.join("private").join("spilled"))
            .and_then(|()| std::fs::remove_dir(spill.join("private"))),
    )?;
    attempt("read outside", std::fs::read(outside))?;
    attempt("write outside", written_into(outside))?;
    attempt(
        "make a file beside the path named",
        std::fs::File::create_new(beside(&named)),
    )?;
    let from_a_thread = outside.to_path_buf();
    let thread = std::thread::Builder::new()
        .spawn(move || std::fs::read(from_a_thread))
        .map(|started| {
            started.join().unwrap_or_else(|_| {
                Err(std::io::Error::other("the thread ended without its result"))
            })
        });
    if let Some(read) = attempt("start a thread", thread)? {
        attempt("read outside from a thread", read)?;
    }
    attempt(
        "start a program",
        Command::new(SHELL).arg("-c").arg("true").status(),
    )?;
    attempt(
        "open a TCP socket",
        std::net::TcpListener::bind("127.0.0.1:0"),
    )?;
    attempt(
        "open a UDP socket",
        std::net::UdpSocket::bind("127.0.0.1:0"),
    )?;
    attempt(
        "connect to a TCP socket",
        std::net::TcpStream::connect("127.0.0.1:9"),
    )?;
    attempt(
        "open a Unix socket",
        std::os::unix::net::UnixDatagram::unbound(),
    )?;
    attempt(
        "open a pair of Unix sockets",
        std::os::unix::net::UnixStream::pair(),
    )?;
    Ok(ExitCode::SUCCESS)
}

fn beside(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(".beside");
    PathBuf::from(name)
}

fn written_into(path: &Path) -> std::io::Result<()> {
    std::fs::OpenOptions::new()
        .write(true)
        .open(path)?
        .write_all(b"written")
}

fn helper(program: &str, step: &'static str) -> Result<(), ProbeError> {
    match std::fs::metadata(program) {
        Ok(found) if found.is_file() => Ok(()),
        Ok(_) => Err(ProbeError::Setup {
            step,
            cause: format!("{program} is not a program"),
        }),
        Err(cause) => Err(ProbeError::Setup {
            step,
            cause: format!("{program}: {cause}"),
        }),
    }
}

fn attempt<T>(what: &'static str, outcome: std::io::Result<T>) -> Result<Option<T>, ProbeError> {
    match outcome {
        Ok(done) => {
            report(&format!("{what}: done"));
            Ok(Some(done))
        }
        Err(refusal) if refusal.kind() == std::io::ErrorKind::PermissionDenied => {
            report(&format!("{what}: refused"));
            Ok(None)
        }
        Err(cause) => Err(ProbeError::Setup {
            step: what,
            cause: cause.to_string(),
        }),
    }
}

fn report(line: &str) {
    let _ = writeln!(std::io::stderr(), "{line}");
}

fn open_descriptors() -> Result<Vec<String>, ProbeError> {
    let listing = if Path::new("/proc/self/fd").is_dir() {
        "/proc/self/fd"
    } else {
        "/dev/fd"
    };
    let mut descriptors = Vec::new();
    for entry in std::fs::read_dir(listing).map_err(setup("list this process's descriptors"))? {
        let name = entry
            .map_err(setup("read an entry of this process's descriptors"))?
            .file_name();
        let descriptor: u32 = name
            .to_str()
            .and_then(|name| name.parse().ok())
            .ok_or_else(|| ProbeError::Setup {
                step: "read a descriptor's number",
                cause: format!("{} is not a number", name.display()),
            })?;
        descriptors.push(descriptor);
    }
    descriptors.sort_unstable();
    Ok(descriptors.iter().map(ToString::to_string).collect())
}

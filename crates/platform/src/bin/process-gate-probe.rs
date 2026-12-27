#![forbid(unsafe_code)]

use std::io::{Read as _, Write as _};
use std::num::NonZeroUsize;
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::sync::{Barrier, Mutex};
use std::time::Duration;

use debar_platform::mapped_file::{
    CopyRefusal, DeclaredLength, MappedFile, MappingError, MappingPlace, MappingRules, Overlay,
    SharedFolder,
};
use debar_platform::process::{
    FreedMemory, InheritedDescriptors, Program, QuestionsRefused, ScannerReach,
    close_the_inherited_descriptors, confine_this_process, confine_this_scanner,
    confinement_in_force, hide_the_confinement_filters_from_this_process,
    limit_each_file_this_process_writes, limit_this_process_memory,
    refuse_the_system_call_filter_to_this_process, refuse_this_process_questions_to_a_filesystem,
    run_to_end,
};
use debar_platform::spill::Spill;
use debar_platform::walk::{WalkRules, Walked, walk};

const NOT_UNDERSTOOD: u8 = 2;
const SETUP_FAILED: u8 = 1;
const SHELL: &str = "/bin/sh";
const REFUSED_AS_NOT_PERMITTED: &str = "Operation not permitted";
const READY_PROCESS_BYTES: u64 = 8 * 1024 * 1024;
const BLOCKS_TO_A_RESULT: usize = 20;
const BYTES_OF_A_RESULT: usize = 2_048;
const IMAGE_IN_USE: &[u8] = b"an image";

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

fn start_a_child_and_wait() -> Result<ExitCode, ProbeError> {
    let this_program = std::env::current_exe().map_err(setup("find this program"))?;
    let this_program = Program::at(&this_program).map_err(setup("name this program"))?;
    run_to_end(
        &this_program,
        &["wait-forever".into()],
        Duration::from_secs(600),
    )
    .map_err(setup("run a child"))?;
    Ok(ExitCode::SUCCESS)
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
        ["start-a-child-and-wait"] => start_a_child_and_wait(),
        ["image-opened-again-while-confined", folder] => {
            image_opened_again_while_confined(Path::new(folder))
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
        _ => memory_probe(words),
    }
}

fn memory_probe(words: &[&str]) -> Result<ExitCode, ProbeError> {
    match words {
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
        [
            "free-memory-on-threads",
            most_kept,
            threads,
            blocks,
            bytes,
            results,
        ] => {
            let work = FreedWork {
                blocks: number(blocks)?,
                bytes: number(bytes)?,
                results_outlive_it: *results == "results-outlive-it",
            };
            memory_kept_by_threads_that_freed_it(number(most_kept)?, number(threads)?, work)
        }
        _ => confinement_probe(words),
    }
}

#[derive(Clone, Copy)]
struct FreedWork {
    blocks: usize,
    bytes: usize,
    results_outlive_it: bool,
}

impl FreedWork {
    fn done(self) -> Vec<Vec<u8>> {
        let mut results = Vec::new();
        for _round in 0..2 {
            let mut held = Vec::new();
            for block in 1..=self.blocks {
                held.push(vec![1_u8; self.bytes]);
                if self.results_outlive_it && block.is_multiple_of(BLOCKS_TO_A_RESULT) {
                    results.push(vec![1_u8; BYTES_OF_A_RESULT]);
                }
            }
        }
        results
    }
}

fn memory_kept_by_threads_that_freed_it(
    most_kept: u64,
    threads: usize,
    work: FreedWork,
) -> Result<ExitCode, ProbeError> {
    let scan_threads = NonZeroUsize::new(threads).ok_or(ProbeError::NotUnderstood)?;
    let kept = FreedMemory::kept_within(most_kept, READY_PROCESS_BYTES, scan_threads.into())
        .map_err(setup("bound the memory kept"))?;
    let every_thread_is_done = Barrier::new(threads.saturating_add(1));
    let one_at_a_time = Mutex::new(());
    let private = std::thread::scope(|scope| {
        for _thread in 0..threads {
            scope.spawn(|| {
                let results = {
                    let _turn = one_at_a_time.lock();
                    let results = work.done();
                    kept.give_back_what_is_kept_past_the_bound();
                    results
                };
                every_thread_is_done.wait();
                every_thread_is_done.wait();
                drop(results);
            });
        }
        every_thread_is_done.wait();
        let private = private_kibibytes();
        every_thread_is_done.wait();
        private
    })?;
    report(&format!("private {private}"));
    Ok(ExitCode::SUCCESS)
}

fn private_kibibytes() -> Result<u64, ProbeError> {
    std::fs::read_to_string("/proc/self/status")
        .map_err(setup("read this process's memory"))?
        .lines()
        .find_map(|line| line.strip_prefix("RssAnon:"))
        .and_then(|held| held.trim().strip_suffix(" kB")?.parse().ok())
        .ok_or(ProbeError::NotUnderstood)
}

fn after_closing_the_inherited_descriptors() -> Result<ExitCode, ProbeError> {
    let inherited =
        close_the_inherited_descriptors(&[]).map_err(setup("close the inherited descriptors"))?;
    report(&format!(
        "descriptors {}",
        match inherited {
            InheritedDescriptors::Closed(_) => "closed".to_owned(),
            InheritedDescriptors::LeftOpen { reason } => format!("left open: {reason}"),
        }
    ));
    report(&format!(
        "program name {}",
        std::env::args_os()
            .next()
            .unwrap_or_default()
            .to_string_lossy()
    ));
    let described = std::fs::read_to_string("/proc/self/fdinfo/0")
        .map_err(setup("read standard input's flags"))?;
    let read_only = described
        .lines()
        .find_map(|line| line.strip_prefix("flags:"))
        .and_then(|flags| i32::from_str_radix(flags.trim(), 8).ok())
        .is_some_and(|flags| flags & libc::O_ACCMODE == libc::O_RDONLY);
    report(&format!(
        "standard input {}",
        if read_only {
            "opened for reading only"
        } else {
            "opened for writing"
        }
    ));
    let mut rest = String::new();
    let _ = std::io::stdin().read_to_string(&mut rest);
    report(&format!("standard input reads {rest:?}"));
    Ok(ExitCode::SUCCESS)
}

fn confinement_probe(words: &[&str]) -> Result<ExitCode, ProbeError> {
    match words {
        ["after-closing-the-inherited-descriptors"] => after_closing_the_inherited_descriptors(),
        ["confined-scanner", image, copies, spill, named, outside] => confined_scanner(
            Path::new(image),
            Path::new(copies),
            Path::new(spill),
            Path::new(named),
            Path::new(outside),
        ),
        [
            "confined-scanner-over-the-spill",
            image,
            spill,
            tree,
            outside,
        ] => confined_over_the_spill(
            Path::new(image),
            Path::new(spill),
            Path::new(tree),
            Path::new(outside),
        ),
        [
            "confined-scanner-after-its-image-directory-moved",
            image,
            moved,
        ] => confined_after_the_image_directory_moved(Path::new(image), Path::new(moved)),
        ["spill-after-confining", directory] => spill_after_confining(Path::new(directory)),
        ["confined-as-a-scanner-after-a-compile", directory] => {
            confined_as_a_scanner_after_a_compile(Path::new(directory))
        }
        ["close-with-a-descriptor-open", file] => {
            report("started");
            let held = std::fs::File::open(file).map_err(setup("open a file"))?;
            let inherited = close_the_inherited_descriptors(&[])
                .map_err(setup("close the inherited descriptors"))?;
            report(&format!("{inherited:?}"));
            drop(held);
            Ok(ExitCode::SUCCESS)
        }
        [
            "with-the-system-call-filter-refused",
            program,
            arguments @ ..,
        ] => {
            refuse_the_system_call_filter_to_this_process()
                .map_err(setup("refuse the system call filter"))?;
            let failed = Command::new(program).args(arguments).exec();
            Err(ProbeError::Setup {
                step: "start the program",
                cause: failed.to_string(),
            })
        }
        ["walk-one-filesystem", refusing, named] => {
            let refused = match *refusing {
                "refusing-nothing" => None,
                "refusing-to-wait" => Some(QuestionsRefused::ThoseThatMayWait),
                "refusing-statx-as-not-existing" => Some(QuestionsRefused::StatxAsNotExisting),
                "refusing-statx-as-not-permitted" => Some(QuestionsRefused::StatxAsNotPermitted),
                _ => return Err(ProbeError::NotUnderstood),
            };
            walk_one_filesystem(Path::new(named), refused)
        }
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

fn walk_one_filesystem(
    named: &Path,
    refused: Option<QuestionsRefused>,
) -> Result<ExitCode, ProbeError> {
    let rules = WalkRules {
        deepest_level: 1,
        most_entries: None,
        one_filesystem: true,
        follow_file_links: true,
        follow_directory_links: true,
        excluded: None,
    };
    if let Some(refused) = refused {
        refuse_this_process_questions_to_a_filesystem(refused)
            .map_err(setup("refuse questions to a filesystem"))?;
    }
    for walked in walk(vec![named.to_owned()], rules, None) {
        report(&match walked {
            Walked::File(file) => format!("file {}", file.path().display()),
            Walked::Skipped { path, reason } => format!("{reason:?} {}", path.display()),
            Walked::Unwalked(unwalked) => {
                format!("{}: {}", unwalked.path.display(), unwalked.failure)
            }
        });
    }
    Ok(ExitCode::SUCCESS)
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
    let descriptor_seven = Path::new(INHERITED_DESCRIPTOR);
    report(&format!(
        "inherited descriptor before: {}",
        open_or_closed(descriptor_seven)
    ));
    let inherited = close_the_inherited_descriptors(&named)
        .map_err(setup("close the inherited descriptors"))?;
    let private = Spill::in_directory(spill, NonZeroUsize::MIN)
        .make_the_private_directory()
        .map_err(setup("make the private spill directory"))?;
    let image_place =
        MappingPlace::hold(&image.join("image")).map_err(setup("hold the image's place"))?;
    let in_use = image_in_use(&image_place)?;
    let confinement = confine_this_scanner(&ScannerReach {
        image_place: &image_place,
        private_spill_directory: Some(&private),
        named: &named,
        inherited: &inherited,
        confinement_required: true,
    })
    .map_err(setup("confine this scanner"))?;
    report(&format!("confinement {confinement:?}"));
    report(&format!("in force {:?}", confinement_in_force()));
    report(&format!(
        "inherited descriptor after: {}",
        open_or_closed(descriptor_seven)
    ));
    let [named] = named;
    let the_image = image.join("image");
    attempt("read the path named", std::fs::read(&named))?;
    attempt("read the image", std::fs::read(&the_image))?;
    attempt("write the image", written_into(&the_image))?;
    attempt_naming_the_filter("truncate the image", truncated(&the_image))?;
    attempt_naming_the_filter("truncate the path named", truncated(&named))?;
    attempt(
        "make a file in the image's directory",
        std::fs::File::create_new(image.join("another")),
    )?;
    attempt(
        "make a file in the copy directory",
        std::fs::File::create_new(copies.join("copy")),
    )?;
    report(&format!(
        "copy the image: {}",
        copied_while_confined(&the_image, copies)
    ));
    report(&format!(
        "read the image in use after its copy was refused: {}",
        if in_use.bytes() == IMAGE_IN_USE {
            "done"
        } else {
            "changed"
        }
    ));
    let spilled = private.path().join("spilled");
    attempt(
        "make a file in the private spill directory",
        std::fs::File::create_new(&spilled),
    )?;
    attempt_naming_the_filter(
        "replace a file in the private spill directory",
        std::fs::File::create(&spilled),
    )?;
    attempt(
        "remove a file in the private spill directory",
        std::fs::remove_file(&spilled),
    )?;
    attempt(
        "make a file in the spill directory",
        std::fs::File::create_new(spill.join("made")),
    )?;
    let sibling = spill.join(SIBLING);
    attempt(
        "read a file beside the private directory",
        std::fs::read(&sibling),
    )?;
    attempt(
        "write a file beside the private directory",
        written_into(&sibling),
    )?;
    attempt(
        "remove a file beside the private directory",
        std::fs::remove_file(&sibling),
    )?;
    attempt("read outside", std::fs::read(outside))?;
    attempt("write outside", written_into(outside))?;
    attempt(
        "read where a link to outside points",
        std::fs::read_link(beside(outside)),
    )?;
    attempt("inspect outside", std::fs::symlink_metadata(outside))?;
    attempt(
        "make a file beside the path named",
        std::fs::File::create_new(beside(&named)),
    )?;
    attempt_threads_programs_and_sockets(outside)
}

fn attempt_threads_programs_and_sockets(outside: &Path) -> Result<ExitCode, ProbeError> {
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

const INHERITED_DESCRIPTOR: &str = "/proc/self/fd/7";
const SIBLING: &str = "sibling";

fn confined_over_the_spill(
    image: &Path,
    spill: &Path,
    tree: &Path,
    outside: &Path,
) -> Result<ExitCode, ProbeError> {
    let named = [tree.to_path_buf()];
    let inherited = close_the_inherited_descriptors(&named)
        .map_err(setup("close the inherited descriptors"))?;
    let private = Spill::in_directory(spill, NonZeroUsize::MIN)
        .make_the_private_directory()
        .map_err(setup("make the private spill directory"))?;
    let image_place =
        MappingPlace::hold(&image.join("image")).map_err(setup("hold the image's place"))?;
    let confinement = confine_this_scanner(&ScannerReach {
        image_place: &image_place,
        private_spill_directory: Some(&private),
        named: &named,
        inherited: &inherited,
        confinement_required: true,
    })
    .map_err(setup("confine this scanner"))?;
    report(&format!("confinement {confinement:?}"));
    let sibling = spill.join(SIBLING);
    attempt(
        "read a file beside the private directory",
        std::fs::read(&sibling),
    )?;
    attempt(
        "write a file beside the private directory",
        written_into(&sibling),
    )?;
    attempt(
        "rename a file beside the private directory",
        std::fs::rename(&sibling, spill.join("renamed")),
    )?;
    attempt(
        "remove a file beside the private directory",
        std::fs::remove_file(&sibling),
    )?;
    attempt(
        "make a file in the spill directory",
        std::fs::File::create_new(spill.join("made")),
    )?;
    attempt(
        "make a directory in the spill directory",
        std::fs::create_dir(spill.join("made-directory")),
    )?;
    let spilled = private.path().join("spilled");
    attempt(
        "make a file in the private spill directory",
        std::fs::File::create_new(&spilled),
    )?;
    attempt(
        "remove a file in the private spill directory",
        std::fs::remove_file(&spilled),
    )?;
    let in_the_tree = tree.join(IN_THE_TREE);
    attempt("read a file in the tree", std::fs::read(&in_the_tree))?;
    attempt("write a file in the tree", written_into(&in_the_tree))?;
    attempt("read outside", std::fs::read(outside))?;
    Ok(ExitCode::SUCCESS)
}

const IN_THE_TREE: &str = "scanned";
const PUT_IN_ITS_PLACE: &str = "put-in-its-place";

fn confined_after_the_image_directory_moved(
    image: &Path,
    moved: &Path,
) -> Result<ExitCode, ProbeError> {
    let inherited =
        close_the_inherited_descriptors(&[]).map_err(setup("close the inherited descriptors"))?;
    let place =
        MappingPlace::hold(&image.join("image")).map_err(setup("hold the image's place"))?;
    std::fs::rename(image, moved).map_err(setup("move the image's directory"))?;
    std::fs::create_dir(image).map_err(setup("put another directory in its place"))?;
    std::fs::write(image.join(PUT_IN_ITS_PLACE), b"not the image's")
        .map_err(setup("write a file in the directory put in its place"))?;
    let confinement = confine_this_scanner(&ScannerReach {
        image_place: &place,
        private_spill_directory: None,
        named: &[],
        inherited: &inherited,
        confinement_required: true,
    })
    .map_err(setup("confine this scanner"))?;
    report(&format!("confinement {confinement:?}"));
    attempt(
        "read the image where its directory moved",
        std::fs::read(moved.join("image")),
    )?;
    attempt(
        "read what was put in its directory's place",
        std::fs::read(image.join(PUT_IN_ITS_PLACE)),
    )?;
    Ok(ExitCode::SUCCESS)
}

fn spill_after_confining(directory: &Path) -> Result<ExitCode, ProbeError> {
    let spill_directory = directory.join("spill");
    let spill = Spill::in_directory(&spill_directory, NonZeroUsize::MIN);
    if let Err(first) = spill.make_the_private_directory() {
        report(&format!("made ahead: {first}"));
    }
    std::fs::create_dir(&spill_directory).map_err(setup("make the spill directory"))?;
    let inherited =
        close_the_inherited_descriptors(&[]).map_err(setup("close the inherited descriptors"))?;
    let image_place =
        MappingPlace::hold(&directory.join("image")).map_err(setup("hold the image's place"))?;
    let confinement = confine_this_scanner(&ScannerReach {
        image_place: &image_place,
        private_spill_directory: None,
        named: &[],
        inherited: &inherited,
        confinement_required: false,
    })
    .map_err(setup("confine this scanner"))?;
    report(&format!("confinement {confinement:?}"));
    match spill.file_for_a_scan() {
        Ok(_) => report("spill: made"),
        Err(error) => report(&format!("spill: {error}")),
    }
    Ok(ExitCode::SUCCESS)
}

fn confined_as_a_scanner_after_a_compile(directory: &Path) -> Result<ExitCode, ProbeError> {
    let inherited =
        close_the_inherited_descriptors(&[]).map_err(setup("close the inherited descriptors"))?;
    let compile = confine_this_process(&[directory], &[directory])
        .map_err(setup("confine this process as a compile"))?;
    report(&format!("compile {compile:?}"));
    report(&format!("in force {:?}", confinement_in_force()));
    let image_place =
        MappingPlace::hold(&directory.join("image")).map_err(setup("hold the image's place"))?;
    let scanner = confine_this_scanner(&ScannerReach {
        image_place: &image_place,
        private_spill_directory: None,
        named: &[],
        inherited: &inherited,
        confinement_required: false,
    });
    report(match scanner {
        Ok(_) => "scanner: confined",
        Err(_) => "scanner: failed",
    });
    report(&format!("in force {:?}", confinement_in_force()));
    Ok(ExitCode::SUCCESS)
}

fn image_opened_again_while_confined(folder: &Path) -> Result<ExitCode, ProbeError> {
    let inherited =
        close_the_inherited_descriptors(&[]).map_err(setup("close the inherited descriptors"))?;
    let image_place =
        MappingPlace::hold(&folder.join("image")).map_err(setup("hold the image's place"))?;
    let open = || match image_in_use(&image_place) {
        Ok(_) => "used".to_owned(),
        Err(ProbeError::Setup { cause, .. }) => format!("refused: {cause}"),
        Err(ProbeError::NotUnderstood) => "not understood".to_owned(),
    };
    report(&format!("image: {}", open()));
    confine_this_scanner(&ScannerReach {
        image_place: &image_place,
        private_spill_directory: None,
        named: &[],
        inherited: &inherited,
        confinement_required: true,
    })
    .map_err(setup("confine this scanner"))?;
    report(&format!("image: {}", open()));
    Ok(ExitCode::SUCCESS)
}

fn image_in_use(place: &MappingPlace) -> Result<MappedFile, ProbeError> {
    MappedFile::open_in(
        place,
        &MappingRules {
            copy_directory: &std::env::temp_dir(),
            largest_copied: u64::MAX,
            declared_length: DeclaredLength {
                prefix_bytes: 0,
                of: |_| u64::try_from(IMAGE_IN_USE.len()).ok(),
            },
            overlay: Overlay::MappedInPlace,
            shared_folder: SharedFolder::NotDeclared,
        },
    )
    .map_err(setup("map the image in use"))
}

fn copied_while_confined(image: &Path, copies: &Path) -> String {
    let rules = MappingRules {
        copy_directory: copies,
        largest_copied: u64::MAX,
        declared_length: DeclaredLength {
            prefix_bytes: 0,
            of: |_| None,
        },
        overlay: Overlay::Copied,
        shared_folder: SharedFolder::NotDeclared,
    };
    match MappedFile::open_copied(image, &rules) {
        Ok(_) => "done".to_owned(),
        Err(MappingError::NotCopied {
            refusal: CopyRefusal::WhileConfined,
            ..
        }) => "refused while confined".to_owned(),
        Err(other) => format!("failed: {other}"),
    }
}

fn open_or_closed(descriptor: &Path) -> &'static str {
    if std::fs::symlink_metadata(descriptor).is_ok() {
        "open"
    } else {
        "closed"
    }
}

fn truncated(path: &Path) -> std::io::Result<std::fs::File> {
    std::fs::OpenOptions::new()
        .write(true)
        .truncate(true)
        .open(path)
}

fn attempt_naming_the_filter<T>(
    what: &'static str,
    outcome: std::io::Result<T>,
) -> Result<(), ProbeError> {
    match outcome {
        Err(refusal) if refusal.raw_os_error() == Some(libc::EPERM) => {
            report(&format!("{what}: refused by the system call filter"));
            Ok(())
        }
        outcome => attempt(what, outcome).map(drop),
    }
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

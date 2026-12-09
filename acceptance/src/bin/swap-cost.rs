#![forbid(unsafe_code)]

use std::fs;
use std::io::Read;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::mpsc;
use std::thread;

use acceptance::{Failure, Outcome};
use debar::memory::{AnonymousMapping, CountingAllocator, PrivateBytes, private_bytes_held};
use debar::{EffectiveSettings, GivenSettings, Image, ImageCheck, Scanner};

#[global_allocator]
static COUNTED: CountingAllocator = CountingAllocator;

const USAGE: &str = "usage: swap-cost [--end-before-the-open|--end-after-the-open] [--retain-anonymous BYTES] [--churn BYTES] SERVED NEWER CORPUS_FILE...\n  Opens the image at SERVED and, while a scan holds that image, scans the corpus on it, publishes NEWER at SERVED,\n  opens it and scans the corpus on it. Prints the private bytes held, heap and anonymous mappings, with one image\n  and with both, as the process counts them. Under callgrind, the endings around the open count its instructions\n  by their difference. --retain-anonymous holds an anonymous mapping of BYTES from the newer image's scans on;\n  --churn makes and releases BYTES of heap and of anonymous mapping just before each reading.";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Ending {
    Measured,
    BeforeTheOpen,
    AfterTheOpen,
}

#[derive(Clone, Copy)]
struct Run {
    ending: Ending,
    retained_anonymous_bytes: usize,
    churned_bytes: usize,
}

fn main() -> ExitCode {
    let arguments: Vec<PathBuf> = std::env::args_os().skip(1).map(PathBuf::from).collect();
    let outcome = run_from(&arguments).and_then(|(run, rest)| match rest {
        [served, newer, corpus @ ..] if !corpus.is_empty() => {
            switch_while_a_scan_holds_the_older(run, served, newer, corpus)
        }
        _ => Err(Failure(USAGE.to_owned())),
    });
    match outcome {
        Ok(()) => ExitCode::SUCCESS,
        Err(Failure(reason)) => {
            eprintln!("swap-cost: {reason}");
            ExitCode::FAILURE
        }
    }
}

fn run_from(mut arguments: &[PathBuf]) -> Outcome<(Run, &[PathBuf])> {
    let mut run = Run {
        ending: Ending::Measured,
        retained_anonymous_bytes: 0,
        churned_bytes: 0,
    };
    loop {
        match arguments {
            [flag, rest @ ..] if flag == Path::new("--end-before-the-open") => {
                run.ending = Ending::BeforeTheOpen;
                arguments = rest;
            }
            [flag, rest @ ..] if flag == Path::new("--end-after-the-open") => {
                run.ending = Ending::AfterTheOpen;
                arguments = rest;
            }
            [flag, bytes, rest @ ..] if flag == Path::new("--retain-anonymous") => {
                run.retained_anonymous_bytes = byte_count(bytes)?;
                arguments = rest;
            }
            [flag, bytes, rest @ ..] if flag == Path::new("--churn") => {
                run.churned_bytes = byte_count(bytes)?;
                arguments = rest;
            }
            _ => return Ok((run, arguments)),
        }
    }
}

fn byte_count(bytes: &Path) -> Outcome<usize> {
    bytes
        .to_str()
        .and_then(|bytes| bytes.parse().ok())
        .ok_or_else(|| Failure(USAGE.to_owned()))
}

fn switch_while_a_scan_holds_the_older(
    run: Run,
    served: &Path,
    newer: &Path,
    corpus: &[PathBuf],
) -> Outcome<()> {
    let (image, scanner) = opened(served)?;
    let contents = corpus_contents(corpus)?;
    let per_scan = scanner.per_scan_settings(&[])?;
    let per_scan = &per_scan;
    let (one_image, two_images) =
        thread::scope(|scope| -> Outcome<(PrivateBytes, PrivateBytes)> {
            let (started, has_started) = mpsc::channel();
            let (release, released) = mpsc::channel::<()>();
            let holding = scope.spawn(move || {
                per_scan.scan_stream(
                    &mut HeldUntilReleased {
                        started,
                        released,
                        waited: false,
                    },
                    PathBuf::from("holding the older image"),
                )
            });
            has_started
                .recv()
                .map_err(|_| Failure("the holding scan never started".to_owned()))?;
            scan_everything(&scanner, &contents)?;
            scan_everything(&scanner, &contents)?;
            let one_image = held_after_churning(run.churned_bytes)?;
            publish(newer, served)?;
            if run.ending == Ending::BeforeTheOpen {
                std::process::exit(0);
            }
            match open_the_newer_image(&image) {
                ImageCheck::Switched => {}
                other => return Err(Failure(format!("the newer image was not taken: {other:?}"))),
            }
            if run.ending == Ending::AfterTheOpen {
                std::process::exit(0);
            }
            let retained = retained_anonymous(run.retained_anonymous_bytes)?;
            scan_everything(&scanner, &contents)?;
            scan_everything(&scanner, &contents)?;
            let two_images = held_after_churning(run.churned_bytes)?;
            drop(retained);
            release
                .send(())
                .map_err(|_| Failure("the holding scan ended early".to_owned()))?;
            holding
                .join()
                .map_err(|_| Failure("the holding scan panicked".to_owned()))?;
            Ok((one_image, two_images))
        })?;
    println!("{}", printed("one image", one_image));
    println!("{}", printed("two images", two_images));
    Ok(())
}

fn printed(held: &str, bytes: PrivateBytes) -> String {
    format!(
        "private bytes with {held}: {} heap {} anonymous {}",
        bytes.total(),
        bytes.heap,
        bytes.anonymous_mappings
    )
}

fn retained_anonymous(bytes: usize) -> Outcome<Option<AnonymousMapping>> {
    if bytes == 0 {
        return Ok(None);
    }
    let mut mapping = AnonymousMapping::of(bytes)?;
    mapping.fill(1);
    Ok(Some(mapping))
}

fn held_after_churning(bytes: usize) -> Outcome<PrivateBytes> {
    if bytes > 0 {
        let mut heap = vec![1_u8; bytes];
        heap.fill(2);
        std::hint::black_box(&heap);
        let mut mapping = AnonymousMapping::of(bytes)?;
        mapping.fill(1);
        std::hint::black_box(&*mapping);
        drop(mapping);
        drop(heap);
    }
    Ok(private_bytes_held())
}

#[inline(never)]
fn open_the_newer_image(image: &Image) -> ImageCheck {
    std::hint::black_box(image.check_now())
}

struct HeldUntilReleased {
    started: mpsc::Sender<()>,
    released: mpsc::Receiver<()>,
    waited: bool,
}

impl Read for HeldUntilReleased {
    fn read(&mut self, _into: &mut [u8]) -> std::io::Result<usize> {
        if !self.waited {
            self.waited = true;
            self.started
                .send(())
                .map_err(|_| std::io::Error::other("nobody waits for the holding scan"))?;
            self.released
                .recv()
                .map_err(|_| std::io::Error::other("the holding scan was never released"))?;
        }
        Ok(0)
    }
}

fn opened(served: &Path) -> Outcome<(Image, Scanner)> {
    let settings = EffectiveSettings::from_given(&GivenSettings {
        settings_file: None,
        environment: Vec::new(),
        command_line: vec![("image.check-interval".to_owned(), "unbounded".to_owned())],
    })?;
    let image = Image::open(served, &settings)?;
    let scanner = Scanner::new(&image, settings)?;
    Ok((image, scanner))
}

fn corpus_contents(corpus: &[PathBuf]) -> Outcome<Vec<(PathBuf, Vec<u8>)>> {
    corpus
        .iter()
        .map(|path| Ok((path.clone(), fs::read(path)?)))
        .collect()
}

fn scan_everything(scanner: &Scanner, contents: &[(PathBuf, Vec<u8>)]) -> Outcome<()> {
    let per_scan = scanner.per_scan_settings(&[])?;
    for (path, bytes) in contents {
        let (_result, _provenance) = per_scan.scan_stream(&mut bytes.as_slice(), path.clone());
    }
    Ok(())
}

fn publish(image: &Path, at: &Path) -> Outcome<()> {
    let next = at.with_extension("next");
    fs::copy(image, &next)?;
    fs::set_permissions(&next, fs::Permissions::from_mode(0o444))?;
    fs::rename(&next, at)?;
    Ok(())
}

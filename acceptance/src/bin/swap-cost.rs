#![forbid(unsafe_code)]

use std::alloc::System;
use std::fs;
use std::io::Read;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::mpsc;
use std::thread;

use acceptance::{Failure, Outcome};
use cap::Cap;
use debar::{EffectiveSettings, GivenSettings, Image, ImageCheck, Scanner};

#[global_allocator]
static ALLOCATOR: Cap<System> = Cap::new(System, usize::MAX);

const USAGE: &str = "usage: swap-cost [--end-before-the-open|--end-after-the-open] [--retain-heap BYTES] [--retain-a-thread] [--churn BYTES] SERVED NEWER CORPUS_FILE...\n  Opens the image at SERVED and, while a scan holds that image, scans the corpus on it, publishes NEWER at SERVED,\n  opens it and scans the corpus on it. Prints, with one image and with both, the heap bytes held, the anonymous\n  regions outside the heap and the threads. Under callgrind, the endings around the open count its instructions by\n  their difference. --retain-heap and --retain-a-thread hold BYTES of heap, or a thread, from the newer image's scans\n  on; --churn allocates and releases BYTES of heap just before each reading.";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Ending {
    Measured,
    BeforeTheOpen,
    AfterTheOpen,
}

#[derive(Clone, Copy)]
struct Run {
    ending: Ending,
    retained_heap_bytes: usize,
    retains_a_thread: bool,
    churned_bytes: usize,
}

struct Held {
    heap_bytes: usize,
    anonymous_regions: usize,
    threads: usize,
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
        retained_heap_bytes: 0,
        retains_a_thread: false,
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
            [flag, rest @ ..] if flag == Path::new("--retain-a-thread") => {
                run.retains_a_thread = true;
                arguments = rest;
            }
            [flag, bytes, rest @ ..] if flag == Path::new("--retain-heap") => {
                run.retained_heap_bytes = byte_count(bytes)?;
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
    let (one_image, two_images) = thread::scope(|scope| -> Outcome<(Held, Held)> {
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
        let retained_heap = std::hint::black_box(vec![1_u8; run.retained_heap_bytes]);
        let (stop_the_retained_thread, stopped) = mpsc::channel::<()>();
        let retained_thread = run
            .retains_a_thread
            .then(|| scope.spawn(move || stopped.recv()));
        scan_everything(&scanner, &contents)?;
        scan_everything(&scanner, &contents)?;
        let two_images = held_after_churning(run.churned_bytes)?;
        drop(retained_heap);
        drop(stop_the_retained_thread);
        if let Some(retained_thread) = retained_thread {
            let _ = retained_thread.join();
        }
        release
            .send(())
            .map_err(|_| Failure("the holding scan ended early".to_owned()))?;
        holding
            .join()
            .map_err(|_| Failure("the holding scan panicked".to_owned()))?;
        Ok((one_image, two_images))
    })?;
    println!("{}", printed("one image", &one_image));
    println!("{}", printed("two images", &two_images));
    Ok(())
}

fn printed(images: &str, held: &Held) -> String {
    format!(
        "held with {images}: heap {} anonymous-regions {} threads {}",
        held.heap_bytes, held.anonymous_regions, held.threads
    )
}

fn held_after_churning(bytes: usize) -> Outcome<Held> {
    if bytes > 0 {
        let mut churned = vec![1_u8; bytes];
        churned.fill(2);
        std::hint::black_box(&churned);
        drop(churned);
    }
    Ok(Held {
        heap_bytes: ALLOCATOR.allocated(),
        anonymous_regions: anonymous_regions()?,
        threads: fs::read_dir("/proc/self/task")?.count(),
    })
}

fn anonymous_regions() -> Outcome<usize> {
    Ok(fs::read_to_string("/proc/self/maps")?
        .lines()
        .filter(|region| region.split_whitespace().nth(5).is_none())
        .count())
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

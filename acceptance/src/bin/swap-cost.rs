#![forbid(unsafe_code)]

use std::fs;
use std::io::Read;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::mpsc;
use std::thread;

use acceptance::{Failure, Outcome};
use debar::{EffectiveSettings, GivenSettings, Image, ImageCheck, Scanner};

const USAGE: &str = "usage: swap-cost [--end-before-the-open|--end-after-the-open] SERVED NEWER CORPUS_FILE...\n  The two endings, under callgrind, count the open's instructions by their difference.\n  Opens the image at SERVED and, while a scan holds that image, scans the corpus on it, publishes NEWER at SERVED,\n  opens it in open_the_newer_image (count its instructions with callgrind's --toggle-collect) and scans the corpus\n  on it. Prints the private bytes held with one image and with both.";

fn main() -> ExitCode {
    let arguments: Vec<PathBuf> = std::env::args_os().skip(1).map(PathBuf::from).collect();
    let (ending, arguments) = match arguments.split_first() {
        Some((first, rest)) if first == "--end-before-the-open" => (Ending::BeforeTheOpen, rest),
        Some((first, rest)) if first == "--end-after-the-open" => (Ending::AfterTheOpen, rest),
        _ => (Ending::Measured, arguments.as_slice()),
    };
    let outcome = match arguments {
        [served, newer, corpus @ ..] if !corpus.is_empty() => {
            switch_while_a_scan_holds_the_older(ending, served, newer, corpus)
        }
        _ => Err(Failure(USAGE.to_owned())),
    };
    match outcome {
        Ok(()) => ExitCode::SUCCESS,
        Err(Failure(reason)) => {
            eprintln!("swap-cost: {reason}");
            ExitCode::FAILURE
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Ending {
    Measured,
    BeforeTheOpen,
    AfterTheOpen,
}

fn switch_while_a_scan_holds_the_older(
    ending: Ending,
    served: &Path,
    newer: &Path,
    corpus: &[PathBuf],
) -> Outcome<()> {
    let (image, scanner) = opened(served)?;
    let contents = corpus_contents(corpus)?;
    let per_scan = scanner.per_scan_settings(&[])?;
    let per_scan = &per_scan;
    let (one_image, two_images) = thread::scope(|scope| -> Outcome<(u64, u64)> {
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
        let one_image = private_bytes()?;
        publish(newer, served)?;
        if ending == Ending::BeforeTheOpen {
            std::process::exit(0);
        }
        match open_the_newer_image(&image) {
            ImageCheck::Switched => {}
            other => return Err(Failure(format!("the newer image was not taken: {other:?}"))),
        }
        if ending == Ending::AfterTheOpen {
            std::process::exit(0);
        }
        scan_everything(&scanner, &contents)?;
        scan_everything(&scanner, &contents)?;
        let two_images = private_bytes()?;
        release
            .send(())
            .map_err(|_| Failure("the holding scan ended early".to_owned()))?;
        holding
            .join()
            .map_err(|_| Failure("the holding scan panicked".to_owned()))?;
        Ok((one_image, two_images))
    })?;
    println!("private bytes with one image: {one_image}");
    println!("private bytes with two images: {two_images}");
    Ok(())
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

fn private_bytes() -> Outcome<u64> {
    let smaps = fs::read_to_string("/proc/self/smaps")?;
    let mut private = 0_u64;
    let mut anonymous = 0_u64;
    let mut private_dirty = 0_u64;
    let mut an_image_mapping = false;
    for line in smaps.lines() {
        let mut fields = line.split_whitespace();
        let Some(first) = fields.next() else { continue };
        if first.contains('-') && !first.ends_with(':') {
            if !an_image_mapping {
                private = private.saturating_add(anonymous.max(private_dirty));
            }
            an_image_mapping = fields.next() == Some("r--s");
            anonymous = 0;
            private_dirty = 0;
            continue;
        }
        let kibibytes: u64 = fields
            .next()
            .and_then(|value| value.parse().ok())
            .unwrap_or(0);
        match first {
            "Anonymous:" => anonymous = kibibytes.saturating_mul(1024),
            "Private_Dirty:" => private_dirty = kibibytes.saturating_mul(1024),
            _ => {}
        }
    }
    if !an_image_mapping {
        private = private.saturating_add(anonymous.max(private_dirty));
    }
    Ok(private)
}

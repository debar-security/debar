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

const USAGE: &str = "usage: swap-cost --end-with-one-image|--end-before-the-open|--end-after-the-open|--end-with-two-images SERVED NEWER CORPUS_FILE...\n  Opens the image at SERVED and, while a scan holds that image, scans the corpus on it, publishes NEWER at SERVED,\n  opens it and scans the corpus on it, exiting at the ending named. Under callgrind, the endings around the open\n  count its instructions by their difference; under massif, the endings with one and two images give the heap held\n  at each.";

fn main() -> ExitCode {
    let arguments: Vec<PathBuf> = std::env::args_os().skip(1).map(PathBuf::from).collect();
    let outcome = match arguments.as_slice() {
        [ending, served, newer, corpus @ ..] if !corpus.is_empty() => match Ending::named(ending) {
            Some(ending) => switch_while_a_scan_holds_the_older(ending, served, newer, corpus),
            None => Err(Failure(USAGE.to_owned())),
        },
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
    WithOneImage,
    BeforeTheOpen,
    AfterTheOpen,
    WithTwoImages,
}

impl Ending {
    fn named(name: &Path) -> Option<Self> {
        match name.to_str()? {
            "--end-with-one-image" => Some(Self::WithOneImage),
            "--end-before-the-open" => Some(Self::BeforeTheOpen),
            "--end-after-the-open" => Some(Self::AfterTheOpen),
            "--end-with-two-images" => Some(Self::WithTwoImages),
            _ => None,
        }
    }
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
    thread::scope(|scope| -> Outcome<()> {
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
        if ending == Ending::WithOneImage {
            std::process::exit(0);
        }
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
        if ending == Ending::WithTwoImages {
            std::process::exit(0);
        }
        release
            .send(())
            .map_err(|_| Failure("the holding scan ended early".to_owned()))?;
        holding
            .join()
            .map_err(|_| Failure("the holding scan panicked".to_owned()))?;
        Ok(())
    })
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

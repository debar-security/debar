#![forbid(unsafe_code)]

use std::io::Read;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use acceptance::database_container::unsigned_container;
use acceptance::{Outcome, compile, scratch_directory, temporary_directory, write_file};
use debar::for_the_crates_own_tests::scan_stream_holding_its_image_while_the_stream_is_read;
use debar::{
    Amount, EffectiveSettings, FileResult, GivenSettings, Image, ImageCheck, Kind, NewerImageDelay,
    Provenance, Scanner, Scope, settings_table,
};

type Checked<T> = Outcome<T>;

const ALPHA: &str = "Test.Alpha.UNOFFICIAL";
const BETA: &str = "Test.Beta.UNOFFICIAL";
const GAMMA: &str = "Test.Gamma.UNOFFICIAL";
const EVERY_SIGNATURE: &[u8] = b"a file holding ALPH and BETA and GAMM among other bytes";
const LONGEST_WAIT: Duration = Duration::from_secs(120);
const NEVER_DUE: (&str, &str) = ("image.check-interval", "unbounded");
const ONE_SCAN_WHILE_ANOTHER_HOLDS_ITS_IMAGE: (&str, &str) = ("threads.scans", "2");
const ALWAYS_DUE: (&str, &str) = ("image.check-interval", "0s");

struct Images {
    directory: acceptance::ScratchDirectory,
    alpha: PathBuf,
    beta: PathBuf,
    gamma: PathBuf,
}

fn images(test: &str) -> Checked<Images> {
    let directory = scratch_directory(test)?;
    let compiled = |name: &str, signature: &str| -> Checked<PathBuf> {
        let databases = directory.join(format!("{name}-databases"));
        std::fs::create_dir(&databases)?;
        write_file(&databases.join("local.ndb"), signature.as_bytes())?;
        Ok(compile(&databases, &directory, name)?.image)
    };
    Ok(Images {
        alpha: compiled("alpha", "Test.Alpha:0:*:414c5048\n")?,
        beta: compiled("beta", "Test.Beta:0:*:42455441\n")?,
        gamma: compiled("gamma", "Test.Gamma:0:*:47414d4d\n")?,
        directory,
    })
}

fn mapped_where_it_was_opened(at: &Path) -> Checked<bool> {
    let at = std::fs::canonicalize(at)?;
    let at = at.to_string_lossy();
    Ok(std::fs::read_to_string("/proc/self/maps")?
        .lines()
        .any(|mapping| {
            mapping
                .split_once('/')
                .is_some_and(|(_, path)| format!("/{path}") == at)
        }))
}

fn publish(image: &Path, at: &Path) -> Checked<()> {
    let next = at.with_extension("next");
    std::fs::copy(image, &next)?;
    std::fs::set_permissions(&next, std::fs::Permissions::from_mode(0o444))?;
    std::fs::rename(&next, at)?;
    Ok(())
}

fn settings(command_line: &[(&str, &str)]) -> Checked<EffectiveSettings> {
    Ok(EffectiveSettings::from_given(&GivenSettings {
        settings_file: None,
        environment: Vec::new(),
        command_line: [ONE_SCAN_WHILE_ANOTHER_HOLDS_ITS_IMAGE]
            .iter()
            .chain(command_line)
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
            .collect(),
    })?)
}

fn digest_of(image: &Path) -> Checked<String> {
    Ok(Image::open(image, &settings(&[])?)?.digest())
}

fn detections(result: &FileResult) -> Vec<String> {
    result.detections().into_iter().map(str::to_owned).collect()
}

fn scanned(scanner: &Scanner) -> Checked<(Vec<String>, Provenance)> {
    let per_scan = scanner.per_scan_settings(&[])?;
    let (result, provenance) =
        per_scan.scan_stream(&mut &EVERY_SIGNATURE[..], PathBuf::from("every signature"));
    Ok((detections(&result), provenance))
}

struct HeldOpen {
    started: mpsc::Sender<()>,
    release: mpsc::Receiver<()>,
    rest: &'static [u8],
}

impl Read for HeldOpen {
    fn read(&mut self, into: &mut [u8]) -> std::io::Result<usize> {
        if !self.rest.is_empty() && self.rest.len() == EVERY_SIGNATURE.len() {
            let _ = self.started.send(());
            let _ = self.release.recv();
        }
        self.rest.read(into)
    }
}

struct ReleasedOnDrop(mpsc::Sender<()>);

impl ReleasedOnDrop {
    fn release(self) -> Checked<()> {
        Ok(self.0.send(())?)
    }
}

fn held_open() -> (HeldOpen, mpsc::Receiver<()>, ReleasedOnDrop) {
    let (started, has_started) = mpsc::channel();
    let (release, released) = mpsc::channel();
    (
        HeldOpen {
            started,
            release: released,
            rest: EVERY_SIGNATURE,
        },
        has_started,
        ReleasedOnDrop(release),
    )
}

#[test]
fn a_running_scanner_takes_a_newly_published_image_without_restarting() -> Checked<()> {
    const REQUIREMENT: &str = "A Running Scanner Takes A Newly Published Image Without Restarting";
    let images = images("image-swap-takes-a-newer-image")?;
    let at = images.directory.join("served.image");
    publish(&images.alpha, &at)?;
    let alpha = digest_of(&images.alpha)?;
    let beta = digest_of(&images.beta)?;

    let image = Image::open(&at, &settings(&[NEVER_DUE])?)?;
    let scanner = Scanner::new(&image, settings(&[NEVER_DUE])?)?;
    let (found, provenance) = scanned(&scanner)?;
    assert_eq!(found, [ALPHA], "{REQUIREMENT}");
    assert_eq!(provenance.image, alpha, "{REQUIREMENT}");

    publish(&images.beta, &at)?;
    let (found, provenance) = scanned(&scanner)?;
    assert_eq!(
        (found, provenance.image),
        (vec![ALPHA.to_owned()], alpha.clone()),
        "{REQUIREMENT}: not checked before image.check-interval has passed"
    );
    assert!(
        matches!(scanner.image().check_now(), ImageCheck::Switched),
        "{REQUIREMENT}"
    );
    let (found, provenance) = scanned(&scanner)?;
    assert_eq!(found, [BETA], "{REQUIREMENT}");
    assert_eq!(provenance.image, beta, "{REQUIREMENT}");
    assert!(
        matches!(scanner.image().check_now(), ImageCheck::Unchanged),
        "{REQUIREMENT}"
    );

    let checked_each_scan = Scanner::new(&image, settings(&[ALWAYS_DUE])?)?;
    publish(&images.alpha, &at)?;
    let started = Instant::now();
    loop {
        let (found, provenance) = scanned(&checked_each_scan)?;
        if provenance.image == alpha {
            assert_eq!(found, [ALPHA], "{REQUIREMENT}");
            break;
        }
        assert!(
            started.elapsed() < LONGEST_WAIT,
            "{REQUIREMENT}: a scanner whose check is always due never took the newer image"
        );
    }

    let check_interval = settings_table()
        .into_iter()
        .find(|setting| setting.scope == Scope::Image && setting.setting == "check-interval")
        .map(|setting| setting.kind);
    assert_eq!(
        check_interval,
        Some(Kind::Duration {
            default: Amount::Bounded(5_000)
        }),
        "{REQUIREMENT}"
    );
    Ok(())
}

#[test]
fn a_running_scanner_compares_a_copied_image_by_the_file_it_was_copied_from() -> Checked<()> {
    const REQUIREMENT: &str = "A Running Scanner Takes A Newly Published Image Without Restarting";
    let images = images("image-swap-copied-image")?;
    let off_a_local_filesystem = temporary_directory("debar-image-swap-copied")?;
    let at = off_a_local_filesystem.join("served.image");
    publish(&images.alpha, &at)?;
    let image = Image::open(&at, &settings(&[NEVER_DUE])?)?;
    let scanner = Scanner::new(&image, settings(&[NEVER_DUE])?)?;
    assert!(
        !mapped_where_it_was_opened(&at)?,
        "{REQUIREMENT}: the image was mapped in place from {}, not copied, so this test does not exercise a copied image",
        at.display()
    );

    assert!(
        matches!(image.check_now(), ImageCheck::Unchanged),
        "{REQUIREMENT}"
    );
    assert!(
        matches!(image.check_now(), ImageCheck::Unchanged),
        "{REQUIREMENT}"
    );
    std::fs::remove_file(&at)?;
    publish(&images.beta, &at)?;
    assert!(
        matches!(image.check_now(), ImageCheck::Switched),
        "{REQUIREMENT}"
    );
    let (found, _) = scanned(&scanner)?;
    assert_eq!(found, [BETA], "{REQUIREMENT}");
    Ok(())
}

#[test]
fn a_running_scanner_watches_the_folder_its_image_path_named_when_first_opened() -> Checked<()> {
    const REQUIREMENT: &str = "A Running Scanner Takes A Newly Published Image Without Restarting";
    let images = images("image-swap-working-directory")?;
    let chosen = images.directory.join("chosen");
    let elsewhere = images.directory.join("elsewhere");
    std::fs::create_dir(&chosen)?;
    std::fs::create_dir(&elsewhere)?;
    publish(&images.alpha, &chosen.join("served.image"))?;
    publish(&images.gamma, &elsewhere.join("served.image"))?;
    let started_in = std::env::current_dir()?;

    std::env::set_current_dir(&chosen)?;
    let opened = Image::open(Path::new("served.image"), &settings(&[NEVER_DUE])?);
    std::env::set_current_dir(&elsewhere)?;
    let watched = (|| -> Checked<(ImageCheck, ImageCheck, Vec<String>)> {
        let image = opened?;
        let scanner = Scanner::new(&image, settings(&[NEVER_DUE])?)?;
        let before = image.check_now();
        publish(&images.beta, &chosen.join("served.image"))?;
        let after = image.check_now();
        let (found, _) = scanned(&scanner)?;
        Ok((before, after, found))
    })();
    std::env::set_current_dir(&started_in)?;
    let (before, after, found) = watched?;

    assert!(
        matches!(before, ImageCheck::Unchanged),
        "{REQUIREMENT}: the image in the new working directory is not a newer image: {before:?}"
    );
    assert!(
        matches!(after, ImageCheck::Switched),
        "{REQUIREMENT}: an image published in the folder first named is taken: {after:?}"
    );
    assert_eq!(found, [BETA], "{REQUIREMENT}");
    Ok(())
}

#[test]
fn every_result_names_the_one_image_its_scan_used() -> Checked<()> {
    const REQUIREMENT: &str = "Every Result Names The One Image Its Scan Used";
    const SCANS_AT_ONCE: usize = 4;
    const SWITCHES: usize = 40;
    let images = images("image-swap-every-result")?;
    let at = images.directory.join("served.image");
    publish(&images.alpha, &at)?;
    let alpha = digest_of(&images.alpha)?;
    let beta = digest_of(&images.beta)?;
    let image = Image::open(&at, &settings(&[NEVER_DUE])?)?;
    let scanner = Scanner::new(&image, settings(&[NEVER_DUE])?)?;

    let per_scan = scanner.per_scan_settings(&[])?;
    let per_scan = &per_scan;
    thread::scope(|scope| -> Checked<()> {
        let (mut held, has_started, release) = held_open();
        let started_on_alpha = scope.spawn(move || {
            scan_stream_holding_its_image_while_the_stream_is_read(
                per_scan,
                &mut held,
                PathBuf::from("started on alpha"),
            )
        });
        has_started.recv_timeout(LONGEST_WAIT)?;
        publish(&images.beta, &at)?;
        assert!(
            matches!(image.check_now(), ImageCheck::Switched),
            "{REQUIREMENT}"
        );
        let (found, provenance) = scanned(&scanner)?;
        assert_eq!(
            (found, provenance.image),
            (vec![BETA.to_owned()], beta.clone())
        );
        release.release()?;
        let (result, provenance) = started_on_alpha.join().map_err(|_| "the scan panicked")?;
        assert_eq!(
            (detections(&result), provenance.image),
            (vec![ALPHA.to_owned()], alpha.clone()),
            "{REQUIREMENT}: a scan started before the switch finishes on its image"
        );
        Ok(())
    })?;

    let named = thread::scope(|scope| -> Checked<Vec<(Vec<String>, String)>> {
        let scanning: Vec<_> = (0..SCANS_AT_ONCE)
            .map(|_| {
                scope.spawn(|| -> Checked<Vec<(Vec<String>, String)>> {
                    let mut named = Vec::new();
                    for _ in 0..SWITCHES {
                        let (found, provenance) = scanned(&scanner)?;
                        named.push((found, provenance.image));
                    }
                    Ok(named)
                })
            })
            .collect();
        for switch in 0..SWITCHES {
            let next = if switch % 2 == 0 {
                &images.alpha
            } else {
                &images.beta
            };
            publish(next, &at)?;
            let _ = image.check_now();
        }
        let mut named = Vec::new();
        for scans in scanning {
            named.extend(scans.join().map_err(|_| "a scan panicked")??);
        }
        Ok(named)
    })?;
    for (found, digest) in named {
        let expected = if digest == alpha {
            ALPHA
        } else if digest == beta {
            BETA
        } else {
            return Err(
                format!("{REQUIREMENT}: a result names {digest}, neither published image").into(),
            );
        };
        assert_eq!(found, [expected], "{REQUIREMENT}: {digest}");
    }
    Ok(())
}

#[test]
fn a_scanner_holds_at_most_two_images() -> Checked<()> {
    const REQUIREMENT: &str = "A Scanner Holds At Most Two Images";
    let images = images("image-swap-two-images")?;
    let at = images.directory.join("served.image");
    publish(&images.alpha, &at)?;
    let image = Image::open(&at, &settings(&[NEVER_DUE])?)?;
    let scanner = Scanner::new(&image, settings(&[NEVER_DUE])?)?;

    let per_scan = scanner.per_scan_settings(&[])?;
    let per_scan = &per_scan;
    thread::scope(|scope| -> Checked<()> {
        let (mut held, has_started, release) = held_open();
        let holding_alpha = scope.spawn(move || {
            scan_stream_holding_its_image_while_the_stream_is_read(
                per_scan,
                &mut held,
                PathBuf::from("holding alpha"),
            )
        });
        has_started.recv_timeout(LONGEST_WAIT)?;
        publish(&images.beta, &at)?;
        assert!(
            matches!(image.check_now(), ImageCheck::Switched),
            "{REQUIREMENT}"
        );
        publish(&images.gamma, &at)?;
        assert!(
            matches!(image.check_now(), ImageCheck::WaitingForScans),
            "{REQUIREMENT}: no third image while a scan holds the oldest"
        );
        assert!(
            matches!(
                image.newer_image_delay(),
                Some(NewerImageDelay::WaitingForScansOnTheOlderImage { .. })
            ),
            "{REQUIREMENT}: the scanner says a newer image waits for scans"
        );
        let (found, _) = scanned(&scanner)?;
        assert_eq!(found, [BETA], "{REQUIREMENT}");
        release.release()?;
        let (result, _) = holding_alpha.join().map_err(|_| "the scan panicked")?;
        assert_eq!(detections(&result), [ALPHA], "{REQUIREMENT}");
        Ok(())
    })?;
    assert!(
        matches!(image.check_now(), ImageCheck::Switched),
        "{REQUIREMENT}"
    );
    assert_eq!(image.newer_image_delay(), None, "{REQUIREMENT}");
    let (found, _) = scanned(&scanner)?;
    assert_eq!(found, [GAMMA], "{REQUIREMENT}");
    Ok(())
}

#[test]
fn a_scan_takes_its_image_only_once_it_holds_the_file_it_scans() -> Checked<()> {
    const REQUIREMENT: &str = "A Scan Takes Its Image Only Once It Holds The File It Scans";
    const IN_ANY_FOLDER: [(&str, &str); 1] = [NEVER_DUE];
    const IN_A_DECLARED_SHARED_FOLDER: [(&str, &str); 2] = [
        ("image.shared-folder-written-only-by-updater", "true"),
        ("image.check-interval", "30min"),
    ];
    for (folder, declared) in [
        ("any", &IN_ANY_FOLDER[..]),
        ("shared", &IN_A_DECLARED_SHARED_FOLDER[..]),
    ] {
        let images = images(&format!("image-swap-stream-in-{folder}-folder"))?;
        let at = images.directory.join("served.image");
        publish(&images.alpha, &at)?;
        let gamma = digest_of(&images.gamma)?;
        let image = Image::open(&at, &settings(declared)?)?;
        let scanner = Scanner::new(&image, settings(declared)?)?;

        let per_scan = scanner.per_scan_settings(&[])?;
        let per_scan = &per_scan;
        thread::scope(|scope| -> Checked<()> {
            let (mut held, has_started, release) = held_open();
            let streaming = scope
                .spawn(move || per_scan.scan_stream(&mut held, PathBuf::from("still streaming")));
            has_started.recv_timeout(LONGEST_WAIT)?;
            for newer in [&images.beta, &images.gamma] {
                publish(newer, &at)?;
                let check = image.check_now();
                assert!(
                    matches!(check, ImageCheck::Switched),
                    "{REQUIREMENT}: in the {folder} folder, a stream still being sent holds no image: {check:?}"
                );
            }
            release.release()?;
            let (result, provenance) = streaming.join().map_err(|_| "the scan panicked")?;
            assert_eq!(
                (detections(&result), provenance.image),
                (vec![GAMMA.to_owned()], gamma.clone()),
                "{REQUIREMENT}: in the {folder} folder, the image current once the stream is held is the one its scan takes"
            );
            Ok(())
        })?;

        publish(&images.alpha, &at)?;
        let check = image.check_now();
        assert!(
            matches!(check, ImageCheck::Switched),
            "{REQUIREMENT}: in the {folder} folder, a scan that gave its result holds no image: {check:?}"
        );
    }
    Ok(())
}

#[test]
fn a_check_that_finds_the_current_images_file_published_again_keeps_it() -> Checked<()> {
    const REQUIREMENT: &str = "A Running Scanner Takes A Newly Published Image Without Restarting";
    let images = images("image-swap-rolled-back")?;
    let at = images.directory.join("served.image");
    publish(&images.alpha, &at)?;
    let image = Image::open(&at, &settings(&[NEVER_DUE])?)?;
    let scanner = Scanner::new(&image, settings(&[NEVER_DUE])?)?;
    let current_kept_aside = images.directory.join("current-kept-aside");
    std::fs::hard_link(&at, &current_kept_aside)?;

    publish(&images.beta, &at)?;
    std::fs::rename(&current_kept_aside, &at)?;
    assert!(
        matches!(image.check_now(), ImageCheck::Unchanged),
        "{REQUIREMENT}: the current image rolled back before the check"
    );
    let (found, _) = scanned(&scanner)?;
    assert_eq!(found, [ALPHA], "{REQUIREMENT}");
    assert_eq!(image.newer_image_delay(), None, "{REQUIREMENT}");

    publish(&images.beta, &at)?;
    assert!(
        matches!(image.check_now(), ImageCheck::Switched),
        "{REQUIREMENT}: no second image was held"
    );
    Ok(())
}

#[test]
fn a_newer_image_that_will_not_open_leaves_the_current_one_in_use() -> Checked<()> {
    const REQUIREMENT: &str = "A Newer Image That Will Not Open Leaves The Current One In Use";
    let images = images("image-swap-refused")?;
    let at = images.directory.join("served.image");
    publish(&images.alpha, &at)?;
    let image = Image::open(&at, &settings(&[NEVER_DUE])?)?;
    let scanner = Scanner::new(&image, settings(&[NEVER_DUE])?)?;

    let current_kept_aside = images.directory.join("current-kept-aside");
    std::fs::hard_link(&at, &current_kept_aside)?;
    let not_an_image = images.directory.join("not-an-image");
    write_file(&not_an_image, b"not a compiled image")?;
    publish(&not_an_image, &at)?;
    match image.check_now() {
        ImageCheck::Refused(refusal) => assert!(
            refusal.to_string().contains(&at.display().to_string()),
            "{REQUIREMENT}: {refusal}"
        ),
        other => return Err(format!("{REQUIREMENT}: {other:?}").into()),
    }
    assert!(
        image
            .refusal()
            .is_some_and(|refusal| refusal.contains(&at.display().to_string())),
        "{REQUIREMENT}: the refusal is reported"
    );
    let (found, _) = scanned(&scanner)?;
    assert_eq!(found, [ALPHA], "{REQUIREMENT}");

    std::fs::remove_file(&at)?;
    assert!(
        matches!(image.check_now(), ImageCheck::Unchanged),
        "{REQUIREMENT}"
    );
    assert!(
        image.refusal().is_some(),
        "{REQUIREMENT}: a check that finds no file at the image path leaves the refusal"
    );

    std::fs::rename(&current_kept_aside, &at)?;
    assert!(
        matches!(image.check_now(), ImageCheck::Unchanged),
        "{REQUIREMENT}"
    );
    assert_eq!(
        image.refusal(),
        None,
        "{REQUIREMENT}: a check that finds the current image at the image path again clears the refusal"
    );

    publish(&not_an_image, &at)?;
    assert!(
        matches!(image.check_now(), ImageCheck::Refused(_)),
        "{REQUIREMENT}"
    );
    publish(&images.beta, &at)?;
    assert!(
        matches!(image.check_now(), ImageCheck::Switched),
        "{REQUIREMENT}"
    );
    assert_eq!(image.refusal(), None, "{REQUIREMENT}");
    let (found, _) = scanned(&scanner)?;
    assert_eq!(found, [BETA], "{REQUIREMENT}");
    Ok(())
}

#[test]
fn the_refusal_reported_is_the_latest_checks_however_many_checks_run_at_once() -> Checked<()> {
    const REQUIREMENT: &str = "A Newer Image That Will Not Open Leaves The Current One In Use";
    const CHECKS_AT_ONCE: usize = 4;
    const PUBLICATIONS: usize = 40;
    let images = images("image-swap-latest-refusal")?;
    let at = images.directory.join("served.image");
    publish(&images.alpha, &at)?;
    let not_an_image = images.directory.join("not-an-image");
    write_file(&not_an_image, b"not a compiled image")?;
    let image = Image::open(&at, &settings(&[NEVER_DUE])?)?;
    let checked_each_scan = Scanner::new(&image, settings(&[ALWAYS_DUE])?)?;

    let publishing = std::sync::atomic::AtomicBool::new(true);
    thread::scope(|scope| -> Checked<()> {
        let checking: Vec<_> = (0..CHECKS_AT_ONCE)
            .map(|_| {
                scope.spawn(|| -> Checked<()> {
                    while publishing.load(std::sync::atomic::Ordering::Relaxed) {
                        let _ = image.check_now();
                        scanned(&checked_each_scan)?;
                    }
                    Ok(())
                })
            })
            .collect();
        let published = (|| -> Checked<()> {
            for publication in 0..PUBLICATIONS {
                let next = if publication % 2 == 0 {
                    &not_an_image
                } else {
                    &images.beta
                };
                publish(next, &at)?;
            }
            Ok(())
        })();
        publishing.store(false, std::sync::atomic::Ordering::Relaxed);
        for checks in checking {
            checks.join().map_err(|_| "a check panicked")??;
        }
        published
    })?;

    let started = Instant::now();
    while !matches!(image.check_now(), ImageCheck::Unchanged) {
        assert!(
            started.elapsed() < LONGEST_WAIT,
            "{REQUIREMENT}: the last image published was never taken"
        );
    }
    assert_eq!(
        image.refusal(),
        None,
        "{REQUIREMENT}: the last image published was taken, so no refusal is current"
    );
    let (found, _) = scanned(&checked_each_scan)?;
    assert_eq!(found, [BETA], "{REQUIREMENT}");
    Ok(())
}

#[test]
fn a_named_pipe_at_the_image_path_is_refused_without_waiting_and_a_later_image_is_taken()
-> Checked<()> {
    const REQUIREMENT: &str = "A Newer Image That Will Not Open Leaves The Current One In Use";
    const LONGEST_REFUSAL: Duration = Duration::from_secs(30);
    let images = images("image-swap-named-pipe")?;
    let at = images.directory.join("served.image");
    publish(&images.alpha, &at)?;
    let image = Image::open(&at, &settings(&[NEVER_DUE])?)?;
    let scanner = Scanner::new(&image, settings(&[NEVER_DUE])?)?;

    std::fs::remove_file(&at)?;
    let made = std::process::Command::new("mkfifo").arg(&at).status()?;
    assert!(made.success(), "{REQUIREMENT}: mkfifo failed: {made}");
    let (checked, check) = mpsc::channel();
    let checking = image.clone();
    thread::spawn(move || {
        let _ = checked.send(checking.check_now());
    });
    match check.recv_timeout(LONGEST_REFUSAL) {
        Ok(ImageCheck::Refused(refusal)) => assert!(
            refusal.to_string().contains(&at.display().to_string()),
            "{REQUIREMENT}: {refusal}"
        ),
        Ok(other) => return Err(format!("{REQUIREMENT}: {other:?}").into()),
        Err(_) => {
            return Err(format!(
                "{REQUIREMENT}: the check waited on the named pipe for {LONGEST_REFUSAL:?}"
            )
            .into());
        }
    }
    let (found, _) = scanned(&scanner)?;
    assert_eq!(found, [ALPHA], "{REQUIREMENT}");

    publish(&images.beta, &at)?;
    assert!(
        matches!(image.check_now(), ImageCheck::Switched),
        "{REQUIREMENT}"
    );
    let (found, _) = scanned(&scanner)?;
    assert_eq!(found, [BETA], "{REQUIREMENT}");
    Ok(())
}

fn compiled_at_versions(
    directory: &Path,
    name: &str,
    signature: &str,
    versions: &[(&str, u32)],
) -> Checked<PathBuf> {
    const BUILT: u64 = 1_767_225_600;
    let databases = directory.join(format!("{name}-databases"));
    std::fs::create_dir(&databases)?;
    for (stem, version) in versions {
        let member = format!("{stem}.ndb");
        let container = unsigned_container(
            stem,
            *version,
            &[(member.as_str(), signature.as_bytes())],
            BUILT,
        );
        write_file(&databases.join(format!("{stem}.cud")), &container)?;
    }
    Ok(compile(&databases, directory, name)?.image)
}

#[test]
fn a_running_scanner_never_takes_an_image_whose_databases_are_older_than_those_of_the_image_it_holds()
-> Checked<()> {
    const REQUIREMENT: &str = "A Running Scanner Never Takes An Image Whose Databases Are Older Than Those Of The Image It Holds";
    let directory = scratch_directory("image-swap-older-databases")?;
    let compiled = |name: &str, signature: &str, versions: &[(&str, u32)]| {
        compiled_at_versions(&directory, name, signature, versions)
    };
    let held = compiled(
        "held",
        "Test.Alpha:0:*:414c5048\n",
        &[("daily", 5), ("main", 3)],
    )?;
    let older = compiled(
        "older",
        "Test.Beta:0:*:42455441\n",
        &[("daily", 4), ("main", 3)],
    )?;
    let mixed = compiled(
        "mixed",
        "Test.Beta:0:*:42455441\n",
        &[("daily", 6), ("main", 2)],
    )?;
    let same = compiled(
        "same",
        "Test.Beta:0:*:42455441\n",
        &[("daily", 5), ("main", 3)],
    )?;
    let dropped = compiled("dropped", "Test.Gamma:0:*:47414d4d\n", &[("daily", 6)])?;
    let newer = compiled(
        "newer",
        "Test.Gamma:0:*:47414d4d\n",
        &[("daily", 6), ("main", 3), ("extra", 1)],
    )?;
    let at = directory.join("served.image");
    publish(&held, &at)?;
    let image = Image::open(&at, &settings(&[NEVER_DUE])?)?;
    let held_digest = image.digest();

    for (refused, database) in [
        (&older, "daily at version 4, older than version 5"),
        (&mixed, "main at version 2, older than version 3"),
        (
            &dropped,
            "no version of the database main, which the image in use records at version 3",
        ),
    ] {
        publish(refused, &at)?;
        match image.check_now() {
            ImageCheck::Refused(refusal) => {
                let refusal = refusal.to_string();
                assert!(
                    refusal.contains(&at.display().to_string()) && refusal.contains(database),
                    "{REQUIREMENT}: {refusal}"
                );
            }
            other => return Err(format!("{REQUIREMENT}: {other:?}").into()),
        }
        assert!(
            image
                .refusal()
                .is_some_and(|refusal| refusal.contains(database)),
            "{REQUIREMENT}: the refusal is reported"
        );
        assert_eq!(image.digest(), held_digest, "{REQUIREMENT}");
    }

    publish(&same, &at)?;
    assert!(
        matches!(image.check_now(), ImageCheck::Switched),
        "{REQUIREMENT}: the same versions are taken"
    );
    assert_eq!(image.refusal(), None, "{REQUIREMENT}");
    publish(&newer, &at)?;
    assert!(
        matches!(image.check_now(), ImageCheck::Switched),
        "{REQUIREMENT}: higher versions are taken, whatever databases the image adds"
    );
    publish(&held, &at)?;
    assert!(
        matches!(image.check_now(), ImageCheck::Refused(_)),
        "{REQUIREMENT}: the image taken first is now older than the one in use"
    );
    Ok(())
}

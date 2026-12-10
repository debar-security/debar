#![forbid(unsafe_code)]

use std::fs;
use std::io::Read;
use std::os::unix::fs::{FileExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::mpsc;
use std::thread;

use acceptance::{Failure, Outcome};
use debar::{EffectiveSettings, GivenSettings, Image, ImageCheck, Scanner};

const USAGE: &str = "usage: swap-cost [--end-before-the-open|--end-after-the-open] [--retain-heap BYTES] [--retain-a-thread] [--touch-reserved BYTES] SERVED NEWER CORPUS_FILE...\n  Opens the image at SERVED and, while a scan holds that image, scans the corpus on it, publishes NEWER at SERVED,\n  opens it and scans the corpus on it. Prints, with one image and with both, the summed size of the private writable\n  mappings and the private pages committed in them, whether the heap region is present, the 64 MiB allocator arenas reserved and the threads. Under\n  callgrind, the endings around the open count its instructions by their difference. --retain-heap and\n  --retain-a-thread hold BYTES of heap, or a thread, from the newer image's scans on; --touch-reserved reserves BYTES\n  of heap in a mapping of their own, untouched before the first reading, and writes to them before the second.";

const A_MAPPING_OF_ITS_OWN_BYTES: usize = 40 << 20;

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
    touched_reserved_bytes: usize,
}

struct Held {
    private_writable_bytes: u64,
    committed_private_bytes: u64,
    heap_region: bool,
    arena_reservations: usize,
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
        touched_reserved_bytes: 0,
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
            [flag, bytes, rest @ ..] if flag == Path::new("--touch-reserved") => {
                run.touched_reserved_bytes = byte_count(bytes)?;
                arguments = rest;
            }
            [flag, bytes, rest @ ..] if flag == Path::new("--retain-heap") => {
                run.retained_heap_bytes = byte_count(bytes)?;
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
        let mut reserved = untouched_reservation(run.touched_reserved_bytes);
        let one_image = held()?;
        let written_span = span_to_be_written(&reserved, run.touched_reserved_bytes)?;
        let present_at_the_first_reading = written_span.map(present_pages).transpose()?;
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
        reserved.resize(run.touched_reserved_bytes, 1);
        std::hint::black_box(&reserved);
        let retained_heap = std::hint::black_box(vec![1_u8; run.retained_heap_bytes]);
        let (stop_the_retained_thread, stopped) = mpsc::channel::<()>();
        let retained_thread = run
            .retains_a_thread
            .then(|| scope.spawn(move || stopped.recv()));
        scan_everything(&scanner, &contents)?;
        scan_everything(&scanner, &contents)?;
        let two_images = held()?;
        let present_at_the_second_reading = written_span.map(present_pages).transpose()?;
        if let (Some(span), Some(before), Some(after)) = (
            written_span,
            present_at_the_first_reading,
            present_at_the_second_reading,
        ) {
            println!(
                "touched reservation: pages-spanned {} present-at-the-first-reading {before} present-at-the-second-reading {after}",
                span.pages
            );
        }
        drop(retained_heap);
        drop(reserved);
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

fn untouched_reservation(bytes: usize) -> Vec<u8> {
    if bytes == 0 {
        return Vec::new();
    }
    Vec::with_capacity(bytes.max(A_MAPPING_OF_ITS_OWN_BYTES))
}

#[derive(Clone, Copy)]
struct WrittenSpan {
    first_page: u64,
    pages: u64,
}

fn span_to_be_written(reserved: &[u8], bytes: usize) -> Outcome<Option<WrittenSpan>> {
    if bytes == 0 {
        return Ok(None);
    }
    let too_far = || Failure("the reservation lies beyond the address space".to_owned());
    let start = u64::try_from(reserved.as_ptr().addr()).map_err(|_| too_far())?;
    let last = u64::try_from(bytes)
        .ok()
        .and_then(|bytes| start.checked_add(bytes))
        .and_then(|end| end.checked_sub(1))
        .ok_or_else(too_far)?;
    let page_bytes = kernel_page_bytes_at(start)?;
    let first_page = start.checked_div(page_bytes).ok_or_else(too_far)?;
    let last_page = last.checked_div(page_bytes).ok_or_else(too_far)?;
    let pages = last_page
        .checked_sub(first_page)
        .and_then(|pages| pages.checked_add(1))
        .ok_or_else(too_far)?;
    Ok(Some(WrittenSpan { first_page, pages }))
}

fn kernel_page_bytes_at(address: u64) -> Outcome<u64> {
    let smaps = fs::read_to_string("/proc/self/smaps")?;
    let mut inside = false;
    for line in smaps.lines() {
        if let Some(kibibytes) = line.strip_prefix("KernelPageSize:") {
            if inside {
                return kibibytes
                    .trim()
                    .strip_suffix("kB")
                    .and_then(|value| value.trim().parse::<u64>().ok())
                    .map(|value| value.saturating_mul(1024))
                    .ok_or_else(|| {
                        Failure(format!("an unreadable line in /proc/self/smaps: {line}"))
                    });
            }
        } else if let Ok(found) = region(line) {
            inside = found.start <= address && address < found.end;
        }
    }
    Err(Failure(format!(
        "no mapping in /proc/self/smaps holds the reservation at {address:#x}"
    )))
}

const PAGEMAP_ENTRY_BYTES: u64 = 8;
const PAGE_PRESENT: u64 = 1 << 63;
const PAGE_SWAPPED: u64 = 1 << 62;

fn present_pages(span: WrittenSpan) -> Outcome<u64> {
    let unaddressable =
        || Failure("the reservation's pagemap entries lie beyond a file offset".to_owned());
    let offset = span
        .first_page
        .checked_mul(PAGEMAP_ENTRY_BYTES)
        .ok_or_else(unaddressable)?;
    let length = span
        .pages
        .checked_mul(PAGEMAP_ENTRY_BYTES)
        .and_then(|length| usize::try_from(length).ok())
        .ok_or_else(unaddressable)?;
    let mut entries = vec![0_u8; length];
    fs::File::open("/proc/self/pagemap")?.read_exact_at(&mut entries, offset)?;
    let (whole_entries, _) = entries.as_chunks::<8>();
    Ok(whole_entries
        .iter()
        .map(|entry| u64::from_le_bytes(*entry))
        .filter(|entry| entry & (PAGE_PRESENT | PAGE_SWAPPED) != 0)
        .map(|_| 1)
        .sum())
}

fn printed(images: &str, held: &Held) -> String {
    format!(
        "held with {images}: private-writable-bytes {} committed-private-bytes {} heap-region {} arena-reservations {} threads {}",
        held.private_writable_bytes,
        held.committed_private_bytes,
        u8::from(held.heap_region),
        held.arena_reservations,
        held.threads
    )
}

const ARENA_RESERVATION_BYTES: u64 = 64 * 1024 * 1024;

struct Region<'maps> {
    start: u64,
    end: u64,
    permissions: &'maps str,
    name: Option<&'maps str>,
}

fn held() -> Outcome<Held> {
    let maps = fs::read_to_string("/proc/self/maps")?;
    let regions = maps.lines().map(region).collect::<Outcome<Vec<_>>>()?;
    let private_writable_bytes = regions
        .iter()
        .filter(|region| is_private_writable(region.permissions))
        .map(|region| region.end.saturating_sub(region.start))
        .sum();
    Ok(Held {
        private_writable_bytes,
        committed_private_bytes: committed_private_bytes()?,
        heap_region: regions.iter().any(|region| region.name == Some("[heap]")),
        arena_reservations: arena_reservations(&regions),
        threads: fs::read_dir("/proc/self/task")?.count(),
    })
}

fn is_private_writable(permissions: &str) -> bool {
    permissions.get(1..2) == Some("w") && permissions.get(3..4) == Some("p")
}

fn committed_private_bytes() -> Outcome<u64> {
    let smaps = fs::read_to_string("/proc/self/smaps")?;
    let mut committed = 0_u64;
    let mut counted = false;
    let mut private_dirty = 0_u64;
    let mut anonymous = 0_u64;
    for line in smaps.lines() {
        let mut fields = line.split_whitespace();
        let Some(first) = fields.next() else { continue };
        if first.ends_with(':') {
            let mut kibibytes = || -> Outcome<u64> {
                fields
                    .next()
                    .and_then(|value| value.parse::<u64>().ok())
                    .map(|value| value.saturating_mul(1024))
                    .ok_or_else(|| {
                        Failure(format!("an unreadable line in /proc/self/smaps: {line}"))
                    })
            };
            match first {
                "Private_Dirty:" => private_dirty = kibibytes()?,
                "Anonymous:" => anonymous = kibibytes()?,
                _ => {}
            }
            continue;
        }
        if counted {
            committed = committed.saturating_add(private_dirty.max(anonymous));
        }
        counted = region(line).is_ok_and(|region| is_private_writable(region.permissions));
        private_dirty = 0;
        anonymous = 0;
    }
    if counted {
        committed = committed.saturating_add(private_dirty.max(anonymous));
    }
    Ok(committed)
}

fn region(line: &str) -> Outcome<Region<'_>> {
    let mut fields = line.split_whitespace();
    let unreadable = || Failure(format!("an unreadable line in /proc/self/maps: {line}"));
    let (start, end) = fields
        .next()
        .and_then(|range| range.split_once('-'))
        .ok_or_else(unreadable)?;
    let permissions = fields.next().ok_or_else(unreadable)?;
    Ok(Region {
        start: u64::from_str_radix(start, 16).map_err(|_| unreadable())?,
        end: u64::from_str_radix(end, 16).map_err(|_| unreadable())?,
        permissions,
        name: fields.nth(3),
    })
}

fn arena_reservations(regions: &[Region<'_>]) -> usize {
    let mut reservations: usize = 0;
    let mut run: Option<(u64, u64)> = None;
    for region in regions.iter().filter(|region| region.name.is_none()) {
        run = match run {
            Some((start, end)) if end == region.start => Some((start, region.end)),
            _ => {
                reservations = reservations
                    .saturating_add(usize::from(run.is_some_and(is_an_arena_reservation)));
                Some((region.start, region.end))
            }
        };
    }
    reservations.saturating_add(usize::from(run.is_some_and(is_an_arena_reservation)))
}

fn is_an_arena_reservation((start, end): (u64, u64)) -> bool {
    end.saturating_sub(start) >= ARENA_RESERVATION_BYTES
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

#![forbid(unsafe_code)]

use std::fs;
use std::io::Read;
use std::os::unix::fs::{FileExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::mpsc;
use std::thread;

use acceptance::{Failure, Outcome};
use debar::for_the_crates_own_tests::scan_stream_holding_its_image_while_the_stream_is_read;
use debar::{EffectiveSettings, FileResult, GivenSettings, Image, ImageCheck, Scanner};

const USAGE: &str = "usage: swap-cost [--end-before-the-open|--end-after-the-open] [--retain-heap BYTES] [--retain-a-thread] [--touch-reserved BYTES] [--per-scan-allocation BYTES] SERVED NEWER CORPUS_FILE...\n  Opens the image at SERVED and, while a scan holds that image, scans the corpus on it, publishes NEWER at SERVED,\n  opens it and scans the corpus on it. Prints, with one image and with both, the summed size of the private writable\n  mappings and the private pages committed in them, whether the heap region is present, the 64 MiB allocator arenas reserved and the threads. Under\n  callgrind, the endings around the open count its instructions by their difference. --retain-heap and\n  --retain-a-thread hold BYTES of heap, written in a mapping of their own, or a thread, from the newer image's scans on; --touch-reserved reserves BYTES\n  of heap in a mapping of their own, untouched before the first reading, and writes to them before the second. --per-scan-allocation holds BYTES of heap while each batch of scans runs,\n  as a per-scan allocation that grew by that much would.";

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
    per_scan_allocation_bytes: usize,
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
        per_scan_allocation_bytes: 0,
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
            [flag, bytes, rest @ ..] if flag == Path::new("--per-scan-allocation") => {
                run.per_scan_allocation_bytes = byte_count(bytes)?;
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
    let mut proc_files = ProcFiles::new();
    let (image, scanner) = opened(served)?;
    let mapped_in_place = image_is_mapped_in_place(&mut proc_files, served)?;
    let contents = corpus_contents(corpus)?;
    let per_scan = scanner.per_scan_settings(&[])?;
    let per_scan = &per_scan;
    let (one_image, two_images) = thread::scope(|scope| -> Outcome<(Held, Held)> {
        let (started, has_started) = mpsc::channel();
        let (release, released) = mpsc::channel::<()>();
        let holding = scope.spawn(move || {
            scan_stream_holding_its_image_while_the_stream_is_read(
                per_scan,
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
        scan_everything(&scanner, &contents, run.per_scan_allocation_bytes)?;
        scan_everything(&scanner, &contents, run.per_scan_allocation_bytes)?;
        let mut reserved = untouched_reservation(run.touched_reserved_bytes);
        let one_image = held(&mut proc_files)?;
        let written_span = span_to_be_written(&reserved, run.touched_reserved_bytes)?;
        let at_the_first_reading = written_span
            .map(|span| reservation_reading(&mut proc_files, span))
            .transpose()?;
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
        let retained_heap =
            std::hint::black_box(written_in_a_mapping_of_its_own(run.retained_heap_bytes));
        let (stop_the_retained_thread, stopped) = mpsc::channel::<()>();
        let retained_thread = run
            .retains_a_thread
            .then(|| scope.spawn(move || stopped.recv()));
        scan_everything(&scanner, &contents, run.per_scan_allocation_bytes)?;
        scan_everything(&scanner, &contents, run.per_scan_allocation_bytes)?;
        let two_images = held(&mut proc_files)?;
        let at_the_second_reading = written_span
            .map(|span| reservation_reading(&mut proc_files, span))
            .transpose()?;
        if let (Some(span), Some(first), Some(second)) =
            (written_span, at_the_first_reading, at_the_second_reading)
        {
            println!("{}", printed_reservation(span, first, second));
        }
        publish(newer, served)?;
        match open_the_newer_image(&image) {
            ImageCheck::WaitingForScans => {}
            other => {
                return Err(Failure(format!(
                    "no scan held the older image while two were measured: {other:?}"
                )));
            }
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
    println!(
        "image placement: {}",
        if mapped_in_place {
            "in place"
        } else {
            "copied"
        }
    );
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

fn written_in_a_mapping_of_its_own(bytes: usize) -> Vec<u8> {
    if bytes == 0 {
        return Vec::new();
    }
    let mut written = Vec::with_capacity(bytes.max(A_MAPPING_OF_ITS_OWN_BYTES));
    written.resize(bytes, 1);
    written
}

#[derive(Clone, Copy)]
struct WrittenSpan {
    address: u64,
    page_bytes: u64,
    first_page: u64,
    pages: u64,
}

#[derive(Clone, Copy)]
struct ReservationReading {
    span_present_pages: u64,
    mapping_counted_bytes: u64,
    mapping_present_bytes: u64,
}

fn span_to_be_written(reserved: &[u8], bytes: usize) -> Outcome<Option<WrittenSpan>> {
    if bytes == 0 {
        return Ok(None);
    }
    let too_far = || Failure("the reservation lies beyond the address space".to_owned());
    let address = u64::try_from(reserved.as_ptr().addr()).map_err(|_| too_far())?;
    let last = u64::try_from(bytes)
        .ok()
        .and_then(|bytes| address.checked_add(bytes))
        .and_then(|end| end.checked_sub(1))
        .ok_or_else(too_far)?;
    let page_bytes = kernel_page_bytes_at(address)?;
    let first_page = address.checked_div(page_bytes).ok_or_else(too_far)?;
    let last_page = last.checked_div(page_bytes).ok_or_else(too_far)?;
    let pages = last_page
        .checked_sub(first_page)
        .and_then(|pages| pages.checked_add(1))
        .ok_or_else(too_far)?;
    Ok(Some(WrittenSpan {
        address,
        page_bytes,
        first_page,
        pages,
    }))
}

fn reservation_reading(files: &mut ProcFiles, span: WrittenSpan) -> Outcome<ReservationReading> {
    let mut holding_the_reservation = None;
    for_each_committed_mapping(files.text("/proc/self/smaps")?, |mapping| {
        if mapping.start <= span.address && span.address < mapping.end {
            holding_the_reservation = Some(mapping);
        }
    })?;
    let mapping = holding_the_reservation.ok_or_else(|| {
        Failure(format!(
            "the counter reads no private writable mapping holding the reservation at {:#x}",
            span.address
        ))
    })?;
    let unaddressable = || Failure("the reservation's mapping is not page-aligned".to_owned());
    let mapping_first_page = mapping
        .start
        .checked_div(span.page_bytes)
        .ok_or_else(unaddressable)?;
    let mapping_pages = mapping
        .end
        .checked_sub(mapping.start)
        .and_then(|bytes| bytes.checked_div(span.page_bytes))
        .ok_or_else(unaddressable)?;
    Ok(ReservationReading {
        span_present_pages: present_pages(span.first_page, span.pages)?,
        mapping_counted_bytes: mapping.committed_bytes,
        mapping_present_bytes: present_pages(mapping_first_page, mapping_pages)?
            .saturating_mul(span.page_bytes),
    })
}

fn printed_reservation(
    span: WrittenSpan,
    first: ReservationReading,
    second: ReservationReading,
) -> String {
    format!(
        "touched reservation: page-bytes {} pages-spanned {} present-at-the-first-reading {} present-at-the-second-reading {} mapping-counted-at-the-first-reading {} mapping-present-at-the-first-reading {} mapping-counted-at-the-second-reading {} mapping-present-at-the-second-reading {}",
        span.page_bytes,
        span.pages,
        first.span_present_pages,
        second.span_present_pages,
        first.mapping_counted_bytes,
        first.mapping_present_bytes,
        second.mapping_counted_bytes,
        second.mapping_present_bytes,
    )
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

fn present_pages(first_page: u64, pages: u64) -> Outcome<u64> {
    let unaddressable =
        || Failure("the reservation's pagemap entries lie beyond a file offset".to_owned());
    let offset = first_page
        .checked_mul(PAGEMAP_ENTRY_BYTES)
        .ok_or_else(unaddressable)?;
    let length = pages
        .checked_mul(PAGEMAP_ENTRY_BYTES)
        .and_then(|length| usize::try_from(length).ok())
        .ok_or_else(unaddressable)?;
    let mut entries = vec![0_u8; length];
    fs::File::open("/proc/self/pagemap")?.read_exact_at(&mut entries, offset)?;
    let (whole_entries, _) = entries.as_chunks::<8>();
    Ok(whole_entries
        .iter()
        .map(|entry| u64::from_le_bytes(*entry))
        .filter(|entry| entry & PAGE_PRESENT != 0)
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

const PROC_FILE_BUFFER_BYTES: usize = 2 << 20;

struct ProcFiles {
    buffer: Vec<u8>,
}

impl ProcFiles {
    fn new() -> Self {
        Self {
            buffer: vec![0; PROC_FILE_BUFFER_BYTES],
        }
    }

    fn text(&mut self, path: &str) -> Outcome<&str> {
        let mut file = fs::File::open(path)?;
        let mut length = 0;
        loop {
            let unfilled = self
                .buffer
                .get_mut(length..)
                .filter(|unfilled| !unfilled.is_empty())
                .ok_or_else(|| {
                    Failure(format!(
                        "{path} is longer than the {PROC_FILE_BUFFER_BYTES}-byte buffer its readings share"
                    ))
                })?;
            match file.read(unfilled)? {
                0 => break,
                read => length = length.saturating_add(read),
            }
        }
        Ok(std::str::from_utf8(
            self.buffer.get(..length).unwrap_or_default(),
        )?)
    }
}

#[derive(Default)]
struct MapsTally {
    private_writable_bytes: u64,
    heap_region: bool,
    arena_reservations: usize,
    unnamed_run: Option<(u64, u64)>,
}

impl MapsTally {
    fn add(&mut self, region: &Region<'_>) {
        if is_private_writable(region.permissions) {
            self.private_writable_bytes = self
                .private_writable_bytes
                .saturating_add(region.end.saturating_sub(region.start));
        }
        self.heap_region |= region.name == Some("[heap]");
        if region.name.is_none() {
            self.unnamed_run = match self.unnamed_run {
                Some((start, end)) if end == region.start => Some((start, region.end)),
                _ => {
                    self.close_unnamed_run();
                    Some((region.start, region.end))
                }
            };
        }
    }

    fn close_unnamed_run(&mut self) {
        self.arena_reservations = self.arena_reservations.saturating_add(usize::from(
            self.unnamed_run.is_some_and(is_an_arena_reservation),
        ));
    }

    fn finish(mut self) -> Self {
        self.close_unnamed_run();
        self.unnamed_run = None;
        self
    }
}

fn held(files: &mut ProcFiles) -> Outcome<Held> {
    let threads = threads(files.text("/proc/self/status")?)?;
    let mut tally = MapsTally::default();
    for line in files.text("/proc/self/maps")?.lines() {
        tally.add(&region(line)?);
    }
    let tally = tally.finish();
    let mut committed_private_bytes = 0_u64;
    for_each_committed_mapping(files.text("/proc/self/smaps")?, |mapping| {
        committed_private_bytes = committed_private_bytes.saturating_add(mapping.committed_bytes);
    })?;
    Ok(Held {
        private_writable_bytes: tally.private_writable_bytes,
        committed_private_bytes,
        heap_region: tally.heap_region,
        arena_reservations: tally.arena_reservations,
        threads,
    })
}

fn threads(status: &str) -> Outcome<usize> {
    status
        .lines()
        .find_map(|line| line.strip_prefix("Threads:"))
        .and_then(|count| count.trim().parse().ok())
        .ok_or_else(|| Failure("/proc/self/status holds no readable Threads line".to_owned()))
}

fn is_private_writable(permissions: &str) -> bool {
    permissions.get(1..2) == Some("w") && permissions.get(3..4) == Some("p")
}

struct MappingCommitted {
    start: u64,
    end: u64,
    committed_bytes: u64,
}

fn for_each_committed_mapping(smaps: &str, mut each: impl FnMut(MappingCommitted)) -> Outcome<()> {
    let mut counted: Option<(u64, u64)> = None;
    let mut private_dirty = 0_u64;
    let mut anonymous = 0_u64;
    let mut finish = |counted: Option<(u64, u64)>, private_dirty: u64, anonymous: u64| {
        if let Some((start, end)) = counted {
            each(MappingCommitted {
                start,
                end,
                committed_bytes: private_dirty.max(anonymous),
            });
        }
    };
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
        finish(counted, private_dirty, anonymous);
        counted = region(line)
            .ok()
            .filter(|region| is_private_writable(region.permissions))
            .map(|region| (region.start, region.end));
        private_dirty = 0;
        anonymous = 0;
    }
    finish(counted, private_dirty, anonymous);
    Ok(())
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
        command_line: vec![
            ("image.check-interval".to_owned(), "unbounded".to_owned()),
            ("threads.scans".to_owned(), "2".to_owned()),
        ],
    })?;
    let image = Image::open(served, &settings)?;
    let scanner = Scanner::new(&image, settings)?;
    Ok((image, scanner))
}

fn image_is_mapped_in_place(files: &mut ProcFiles, served: &Path) -> Outcome<bool> {
    let served = fs::canonicalize(served)?;
    let served = served
        .to_str()
        .ok_or_else(|| Failure(format!("{} is not UTF-8", served.display())))?;
    Ok(files.text("/proc/self/maps")?.lines().any(|mapping| {
        mapping
            .split_once('/')
            .is_some_and(|(_, path)| format!("/{path}") == served)
    }))
}

fn corpus_contents(corpus: &[PathBuf]) -> Outcome<Vec<(PathBuf, Vec<u8>)>> {
    corpus
        .iter()
        .map(|path| Ok((path.clone(), fs::read(path)?)))
        .collect()
}

fn scan_everything(
    scanner: &Scanner,
    contents: &[(PathBuf, Vec<u8>)],
    per_scan_allocation_bytes: usize,
) -> Outcome<()> {
    let _held_for_the_scans = std::hint::black_box(vec![1_u8; per_scan_allocation_bytes]);
    let per_scan = scanner.per_scan_settings(&[])?;
    for (path, bytes) in contents {
        let (result, _provenance) = per_scan.scan_stream(&mut bytes.as_slice(), path.clone());
        if !matches!(result, FileResult::Scanned { .. }) {
            return Err(Failure(format!(
                "the scan of the corpus file {} did not complete: {result:?}",
                path.display()
            )));
        }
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

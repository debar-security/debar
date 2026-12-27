#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

use std::collections::BTreeSet;
use std::path::Path;

use debar::{
    EffectiveSettings, Environment, FreeSpaceUnread, GivenSettings, Listing, MemoryBudget,
    MemorySetBy, MemoryThisProcessMayUse, Value, settings_listing,
};

const SIZING_PAGE: &str = include_str!("../../docs/sizing-memory-and-disk.md");
const SERVERLESS_PAGE: &str = include_str!("../../docs/serverless.md");

const MEBIBYTE: u64 = 1024 * 1024;
const GIBIBYTE: u64 = 1024 * MEBIBYTE;
const STEP: u64 = 16_842_752;
const DEFAULT_LARGEST_PICTURE: u64 = 576 * MEBIBYTE;
const DEFAULT_DECODER: u64 = 264 * MEBIBYTE;
const DECODERS_BESIDE_A_PICTURE: u64 = 64 * MEBIBYTE;
const READY_PROCESS: u64 = 64 * MEBIBYTE;
const SPILL_DIRECTORY: &str = "/function/tmp";
const CRAFTED_FILES_HEADING: &str = "## What a crafted file reaches first";
const SETTINGS_OF_A_SMALLER_FUNCTION: [&str; 3] = [
    "memory.decoder=64MiB",
    "memory.picture-or-script=160MiB",
    "memory.matching-state=96MiB",
];
const LOWERED_LIMITS: [&str; 7] = [
    "limits.scan-size=100MiB",
    "limits.file-size=50MiB",
    "limits.objects=1000",
    "limits.decoded-solid-archive-size=128MiB",
    "memory.decoder=64MiB",
    "memory.picture-or-script=64MiB",
    "memory.type-finds=16384",
];

struct Function {
    memory: u64,
    free_bytes: u64,
}

impl Environment for Function {
    fn memory_this_process_may_use(&self) -> Result<MemoryThisProcessMayUse, String> {
        Ok(MemoryThisProcessMayUse {
            bytes: self.memory,
            set_by: MemorySetBy::MachineMemory,
        })
    }

    fn free_bytes_for_this_user(&self, _directory: &Path) -> Result<u64, FreeSpaceUnread> {
        Ok(self.free_bytes)
    }
}

#[derive(Clone, Copy)]
struct Room {
    peak: u64,
    kept: u64,
    temporary: u64,
}

fn effective_in(function: &Function, settings: &[&str]) -> EffectiveSettings {
    let mut command_line = vec![
        ("spill.directory".to_owned(), SPILL_DIRECTORY.to_owned()),
        ("threads.scans".to_owned(), "1".to_owned()),
    ];
    command_line.extend(settings.iter().map(|setting| {
        let (name, value) = setting.split_once('=').unwrap();
        (name.to_owned(), value.to_owned())
    }));
    let given = GivenSettings {
        settings_file: None,
        environment: Vec::new(),
        command_line,
    };
    EffectiveSettings::from_given_in(&given, function).unwrap()
}

fn room_of(effective: &EffectiveSettings) -> Room {
    let listing = settings_listing(effective, Listing::Described);
    let bytes_after = |name: &str| -> u64 {
        listing
            .lines()
            .find_map(|line| line.strip_prefix(&format!("# {name}: ")))
            .and_then(|amount| amount.strip_suffix(" bytes"))
            .map(|amount| amount.parse().unwrap())
            .unwrap()
    };
    Room {
        peak: bytes_after("one scan's peak memory"),
        kept: bytes_after("one scan's kept content, in memory and its spill together"),
        temporary: bytes_after("one scan's temporary space, its spill"),
    }
}

fn room(settings: &[&str]) -> Room {
    room_of(&effective_in(&roomy_function(), settings))
}

fn roomy_function() -> Function {
    Function {
        memory: 1 << 42,
        free_bytes: 1 << 50,
    }
}

fn budget_of(memory: u64) -> u64 {
    let function = Function {
        memory,
        free_bytes: GIBIBYTE,
    };
    let effective = effective_in(&function, &[]);
    let budget = effective
        .settings()
        .iter()
        .find(|entry| entry.setting().name() == "memory.budget")
        .unwrap()
        .value()
        .clone();
    match budget {
        Value::MemoryBudget(MemoryBudget::Bounded(bytes)) => bytes,
        other => panic!("memory.budget did not resolve to a size: {other:?}"),
    }
}

fn spill_space_of(free_bytes: u64) -> u64 {
    let function = Function {
        memory: 4 * GIBIBYTE,
        free_bytes,
    };
    room_of(&effective_in(&function, &[])).temporary
}

#[allow(clippy::cast_precision_loss, clippy::as_conversions)]
fn gigabytes(bytes: u64) -> f64 {
    bytes as f64 / 1e9
}

fn with_commas(number: u64) -> String {
    let digits = number.to_string();
    let mut written = String::new();
    for (position, digit) in digits.chars().enumerate() {
        if position > 0 && (digits.len() - position).is_multiple_of(3) {
            written.push(',');
        }
        written.push(digit);
    }
    written
}

fn numbers_of_nine_digits_or_more(page: &str) -> BTreeSet<u64> {
    let mut found = BTreeSet::new();
    let mut run = String::new();
    for character in page.chars().chain(std::iter::once(' ')) {
        if character.is_ascii_digit() || (character == ',' && !run.is_empty()) {
            run.push(character);
            continue;
        }
        let digits: String = run.chars().filter(char::is_ascii_digit).collect();
        if digits.len() >= 9 && digits.len() <= 15 {
            found.insert(digits.parse().unwrap());
        }
        run.clear();
    }
    found
}

fn sizing_page_outside_its_crafted_files() -> String {
    let (before, from_the_heading) = SIZING_PAGE.split_once(CRAFTED_FILES_HEADING).unwrap();
    let after = from_the_heading
        .split_once("\n## ")
        .map_or("", |(_, rest)| rest);
    format!("{before}{after}")
}

struct Quoted {
    page: &'static str,
    known: BTreeSet<u64>,
}

impl Quoted {
    fn quotes(&mut self, what: &str, number: u64) {
        assert!(
            self.page.contains(&with_commas(number)),
            "the page does not quote {what}, {} (it prints {number})",
            with_commas(number)
        );
        self.known.insert(number);
    }

    fn quotes_the_room(&mut self, what: &str, room: Room) {
        self.quotes(&format!("{what}: peak memory"), room.peak);
        self.quotes(&format!("{what}: temporary space"), room.temporary);
    }

    fn says(&self, sentence: &str) {
        assert!(
            self.page.contains(sentence),
            "the page does not say: {sentence}"
        );
    }

    fn knows(&mut self, number: u64) {
        self.known.insert(number);
    }

    fn quotes_nothing_else(&self) {
        let quoted = numbers_of_nine_digits_or_more(self.page);
        let stray: Vec<String> = quoted
            .difference(&self.known)
            .map(|number| with_commas(*number))
            .collect();
        assert!(
            stray.is_empty(),
            "the page quotes figures that nothing here derives, so they can be stale: {stray:?}"
        );
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn the_sizing_page_quotes_the_figures_debar_settings_describe_prints() {
    let defaults = room(&[]);
    let mut page = Quoted {
        page: Box::leak(sizing_page_outside_its_crafted_files().into_boxed_str()),
        known: BTreeSet::new(),
    };

    for line in [
        format!("# one scan's peak memory: {} bytes", defaults.peak),
        format!(
            "# one scan's kept content, in memory and its spill together: {} bytes",
            defaults.kept
        ),
        format!(
            "# one scan's temporary space, its spill: {} bytes",
            defaults.temporary
        ),
    ] {
        assert!(page.page.contains(&line), "the page does not print: {line}");
    }
    page.knows(defaults.peak);
    page.knows(defaults.kept);
    page.knows(defaults.temporary);
    page.quotes("the defaults' peak memory", defaults.peak);
    page.quotes("the defaults' kept content", defaults.kept);
    page.quotes("the defaults' temporary space", defaults.temporary);

    let picture_lowered = room(&["memory.picture-or-script=64MiB"]);
    page.quotes(
        "peak at memory.picture-or-script=64MiB",
        picture_lowered.peak,
    );
    page.quotes(
        "what memory.picture-or-script=64MiB lowers the peak by",
        defaults.peak - picture_lowered.peak,
    );
    let costing_nothing = DEFAULT_LARGEST_PICTURE - (defaults.peak - picture_lowered.peak);
    let held_by_matching_one_object = costing_nothing + DECODERS_BESIDE_A_PICTURE - DEFAULT_DECODER;
    page.quotes(
        "what matching one object holds",
        held_by_matching_one_object,
    );
    let largest_costing_nothing = costing_nothing / MEBIBYTE;
    page.says(&format!(
        "any value up to {largest_costing_nothing} MiB gives this peak"
    ));
    page.says(&format!(
        "{largest_costing_nothing} MiB gives the same peak and leaves fewer"
    ));
    let both_lowered = room(&["memory.picture-or-script=64MiB", "memory.decoder=64MiB"]);
    page.quotes(
        "peak at memory.picture-or-script=64MiB and memory.decoder=64MiB",
        both_lowered.peak,
    );
    page.quotes(
        "what both lower the peak by",
        defaults.peak - both_lowered.peak,
    );
    page.says(&format!(
        "any `memory.picture-or-script` up to {} MiB gives this peak",
        held_by_matching_one_object / MEBIBYTE
    ));
    for gibibytes in [1, 2] {
        let raised = room(&[&format!("memory.picture-or-script={gibibytes}GiB")]);
        page.quotes(
            &format!("peak at memory.picture-or-script={gibibytes}GiB"),
            raised.peak,
        );
        page.quotes(
            &format!("what memory.picture-or-script={gibibytes}GiB raises the peak by"),
            raised.peak - defaults.peak,
        );
    }

    let uploads_of_10_mib = [
        "limits.scan-size=100MiB",
        "limits.file-size=10MiB",
        "limits.decoded-solid-archive-size=100MiB",
        "memory.picture-or-script=64MiB",
    ];
    let depth_16 = room(&uploads_of_10_mib);
    let depth_8 = room(&[&uploads_of_10_mib[..], &["limits.depth=8"]].concat());
    page.quotes_the_room("limits.depth=8 with the upload limits", depth_8);
    page.quotes(
        "what limits.depth=8 lowers the peak by",
        depth_16.peak - depth_8.peak,
    );
    page.quotes(
        "what each level of depth holds",
        (depth_16.peak - depth_8.peak) / 8,
    );

    page.quotes_the_room("the lowered limits", room(&LOWERED_LIMITS));

    for upload_mebibytes in [1, 10, 50, 100] {
        let decoded = format!("{}MiB", upload_mebibytes * 10);
        let upload = format!("{upload_mebibytes}MiB");
        let all_three = room(&[
            &format!("limits.scan-size={decoded}"),
            &format!("limits.file-size={decoded}"),
            &format!("limits.decoded-solid-archive-size={decoded}"),
        ]);
        let with_picture = room(&[
            &format!("limits.scan-size={decoded}"),
            &format!("limits.file-size={decoded}"),
            &format!("limits.decoded-solid-archive-size={decoded}"),
            "memory.picture-or-script=64MiB",
        ]);
        let file_size_at_the_upload = room(&[
            &format!("limits.scan-size={decoded}"),
            &format!("limits.file-size={upload}"),
            &format!("limits.decoded-solid-archive-size={decoded}"),
            "memory.picture-or-script=64MiB",
        ]);
        page.quotes_the_room(
            &format!("an upload cap of {upload}, all three limits at {decoded}"),
            all_three,
        );
        page.quotes_the_room(
            &format!("an upload cap of {upload}, with memory.picture-or-script=64MiB"),
            file_size_at_the_upload,
        );
        if upload_mebibytes == 10 {
            page.quotes_the_room(
                "the 10 MiB site with memory.picture-or-script=64MiB",
                with_picture,
            );
            page.says(&format!(
                "need about {:.1} GB of memory and {:.1} GB of temporary space",
                gigabytes(with_picture.peak),
                gigabytes(with_picture.temporary)
            ));
            page.says(&format!(
                "about {:.1} GB for each scan",
                gigabytes(with_picture.peak + with_picture.temporary)
            ));
            page.says(&format!(
                "brings the temporary space to about {:.2} GB",
                gigabytes(file_size_at_the_upload.temporary)
            ));
        }
    }

    let everything_held = room(&["memory.produced-bytes=10GiB"]);
    page.quotes("peak at memory.produced-bytes=10GiB", everything_held.peak);
    assert_eq!(everything_held.temporary, 0, "the page says nothing spills");

    let chunks = defaults.kept.div_ceil(131_072);
    let held = 16 * MEBIBYTE / 131_072;
    let steps = (chunks - held).div_ceil(128);
    assert_eq!(steps * STEP, defaults.temporary);
    assert!(
        page.page.contains(&format!(
            "⌈({} − {held}) ÷ 128⌉ = {steps} steps",
            with_commas(chunks)
        )),
        "the page's worked step count is not {chunks} chunks less {held} held, in {steps} steps"
    );

    let kept_terms = [
        400 * MEBIBYTE,
        9 * 100 * MEBIBYTE,
        100 * MEBIBYTE,
        400 * MEBIBYTE,
        128 * MEBIBYTE,
        17 * MEBIBYTE,
        2 * GIBIBYTE,
    ];
    assert_eq!(
        kept_terms.iter().sum::<u64>(),
        defaults.kept,
        "the kept bound's terms at the defaults no longer add up to what is printed"
    );
    for term in kept_terms {
        page.knows(term);
    }
    page.knows(100 * MEBIBYTE);

    page.quotes_nothing_else();
}

#[test]
fn the_serverless_page_quotes_the_figures_debar_settings_prints() {
    let defaults = room(&[]);
    let mut page = Quoted {
        page: SERVERLESS_PAGE,
        known: BTreeSet::new(),
    };
    page.quotes("one scan's peak at the defaults", defaults.peak);
    page.quotes("one scan's worst-case spill", defaults.temporary);
    for gibibytes in [1, 4, 10] {
        page.quotes(
            &format!("memory.budget at auto in a function of {gibibytes} GiB"),
            budget_of(gibibytes * GIBIBYTE),
        );
    }
    let in_a_smaller_function = room(&SETTINGS_OF_A_SMALLER_FUNCTION).peak;
    page.quotes("peak in a function of 512 MiB", in_a_smaller_function);
    let budget_of_512_mib = (512 * MEBIBYTE - READY_PROCESS) / 8 * 7;
    page.quotes("7/8 of a function of 512 MiB", budget_of_512_mib);
    assert!(in_a_smaller_function <= budget_of_512_mib);
    page.quotes(
        "the ready process, one scan's peak and a full /tmp of 512 MiB",
        READY_PROCESS + defaults.peak + 512 * MEBIBYTE,
    );
    for (picture, function) in [("1GiB", 1536), ("2GiB", 3072)] {
        let peak = room(&[&format!("memory.picture-or-script={picture}")]).peak;
        page.quotes(&format!("peak at memory.picture-or-script={picture}"), peak);
        assert!(
            peak <= (function * MEBIBYTE - READY_PROCESS) / 8 * 7,
            "{picture} does not fit the function of {function} MiB the page names"
        );
    }
    let share_of_512_mib = spill_space_of(512 * MEBIBYTE);
    page.quotes("the spill.space a 512 MiB /tmp gives", share_of_512_mib);
    assert!(
        page.page
            .contains(&format!("gives {} steps", share_of_512_mib / STEP)),
        "the page's steps for a 512 MiB /tmp are not {}",
        share_of_512_mib / STEP
    );
    assert!(
        page.page
            .contains(&format!("{} steps", spill_space_of(4 * GIBIBYTE) / STEP)),
        "the page's steps for a 4 GiB /tmp are not {}",
        spill_space_of(4 * GIBIBYTE) / STEP
    );
    page.quotes_nothing_else();
}

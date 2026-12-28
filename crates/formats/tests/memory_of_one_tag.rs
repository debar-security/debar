#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing
)]

use std::alloc::System;
use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::sync::{Mutex, PoisonError};

use cap::Cap;
use debar_formats::{
    BoundedMemory, ByteStore, ContextOfTheObject, DEFAULT_DEEPEST_RTF_OBJECT_DATA,
    DecoderHistoryHeld, FormatModule as _, HTML_PAGES, Limit, ModuleContext, ModuleOutput, Object,
    ProducedBytesHeld, Production, Reached, Room, StoreError, StoreFault,
};
use debar_image::ObjectKind;
use debar_matching::WorkMeter;
use debar_platform::input::{InputError, ObjectBytes};

#[global_allocator]
static ALLOCATOR: Cap<System> = Cap::new(System, usize::MAX);

static MEASURED_ALONE: Mutex<()> = Mutex::new(());

const HELD_BESIDE_THE_SETTING: usize = 512 * 1024;
const SMALLEST_TAG: usize = 512 * 1024;
const DOUBLINGS: u32 = 4;
const ENCODED: &str = "language=JScript.Encode ";

struct Counts {
    reading: BoundedMemory,
    produced: ProducedBytesHeld,
    kept: Cell<usize>,
    most_beside_what_is_charged: Cell<usize>,
    most_charged_to_the_reading: Cell<u64>,
    finished: RefCell<Vec<Rc<Vec<u8>>>>,
}

impl Counts {
    fn look(&self) {
        let charged = usize::try_from(self.reading.held() + self.produced.bytes()).unwrap();
        let beside = ALLOCATOR
            .allocated()
            .saturating_sub(self.kept.get() + charged);
        self.most_beside_what_is_charged
            .set(self.most_beside_what_is_charged.get().max(beside));
        self.most_charged_to_the_reading.set(
            self.most_charged_to_the_reading
                .get()
                .max(self.reading.held()),
        );
    }
}

struct CountingStore(Rc<Counts>);

struct Kept {
    pieces: Vec<Vec<u8>>,
    counts: Rc<Counts>,
}

impl ByteStore for CountingStore {
    fn produce(&self) -> Result<Box<dyn Production>, StoreError> {
        Ok(Box::new(Kept {
            pieces: Vec::new(),
            counts: self.0.clone(),
        }))
    }

    fn memory_it_can_give_back(&self) -> u64 {
        0
    }

    fn give_back_memory(&self, _bytes: u64) {}
}

impl Production for Kept {
    fn write(&mut self, bytes: &[u8]) -> Result<(), StoreError> {
        self.counts.look();
        self.pieces.push(bytes.to_vec());
        self.counts.kept.set(self.counts.kept.get() + bytes.len());
        Ok(())
    }

    fn length(&self) -> u64 {
        self.pieces
            .iter()
            .map(|piece| piece.as_slice().length())
            .sum()
    }

    fn read_back(&self, _offset: u64, _into: &mut [u8]) -> Result<(), InputError> {
        panic!("nothing of a page is read back before it is finished");
    }

    fn kept_whole(&self) -> Result<(), &StoreFault> {
        Ok(())
    }

    fn finished(self: Box<Self>) -> Rc<dyn ObjectBytes> {
        let unit = KeptUnit(Rc::new(self.pieces.concat()));
        self.counts.finished.borrow_mut().push(unit.0.clone());
        Rc::new(unit)
    }
}

struct KeptUnit(Rc<Vec<u8>>);

impl ObjectBytes for KeptUnit {
    fn length(&self) -> u64 {
        self.0.as_slice().length()
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.0.as_slice().read_at(offset, into)
    }
}

struct FirstView {
    bytes: Rc<Vec<u8>>,
    most_beside_what_is_charged: usize,
    most_charged_to_the_reading: u64,
    names_the_limit: bool,
}

fn first_view_within(page: &[u8], reading: Option<u64>) -> FirstView {
    let work = WorkMeter::unlimited();
    let decoders = DecoderHistoryHeld::default();
    let counts = Rc::new(Counts {
        reading: BoundedMemory::bounded_by(reading),
        produced: ProducedBytesHeld::default(),
        kept: Cell::new(0),
        most_beside_what_is_charged: Cell::new(0),
        most_charged_to_the_reading: Cell::new(0),
        finished: RefCell::new(Vec::new()),
    });
    let store = CountingStore(counts.clone());
    let context = || {
        ModuleContext::new(
            ContextOfTheObject {
                room: Room {
                    scan_time_spent: false,
                    largest_file: None,
                    scan_bytes_left: None,
                    files_left: None,
                },
                room_to_produce: 0,
                most_files: None,
                deepest_level: 16,
                most_decoded_script_bytes: None,
                largest_page_normalised: None,
                largest_page_without_tags: None,
                largest_text_normalised: None,
                largest_vba_module: None,
                deepest_rtf_object_data: DEFAULT_DEEPEST_RTF_OBJECT_DATA,
                largest_decoder_history: 0,
                found_inside_another: false,
                facts_wanted: false,
                records_wanted: false,
                current_kind: ObjectKind::Html,
                text_normalised_in_pieces_of: None,
            },
            None,
            work.clone(),
            &counts.produced,
            &decoders,
            &counts.reading,
        )
        .keeping_produced_bytes_in(&store)
    };
    let object = Object::held(page.to_vec(), work.clone());
    let before = ALLOCATOR.allocated();
    let mut opening = context();
    let mut views = HTML_PAGES.open(object, &mut opening).unwrap();
    let mut asked = context();
    let first = views.next(&mut asked).unwrap();
    assert!(matches!(first, Some(ModuleOutput::Part(_))));
    let names_the_limit = opening
        .into_refusals()
        .into_iter()
        .chain(asked.into_refusals())
        .any(|reached| matches!(reached, Reached::Silently(Limit::RegeneratedReadingMemory)));
    let bytes = counts.finished.borrow()[0].clone();
    FirstView {
        bytes,
        most_beside_what_is_charged: counts
            .most_beside_what_is_charged
            .get()
            .saturating_sub(before),
        most_charged_to_the_reading: counts.most_charged_to_the_reading.get(),
        names_the_limit,
    }
}

struct TagShape {
    named: &'static str,
    page: fn(usize) -> String,
}

const LONG_VALUE: usize = 1000;

fn filled(start: &str, argument: &str, length: usize, end: &str) -> String {
    let times = length / argument.len();
    format!("<html>{start}{}{end}", argument.repeat(times))
}

const CLOSED: &str = ">x</script>after</html>";

const TAGS: &[TagShape] = &[
    TagShape {
        named: "an encoded script of tiny arguments",
        page: |length| filled(&format!("<script {ENCODED}"), "b ", length, CLOSED),
    },
    TagShape {
        named: "an encoded script of long values",
        page: |length| {
            let argument = format!("a=\"{}\" ", "V".repeat(LONG_VALUE));
            filled(&format!("<script {ENCODED}"), &argument, length, CLOSED)
        },
    },
    TagShape {
        named: "an encoded script of one value",
        page: |length| {
            filled(
                &format!("<script {ENCODED} a=\""),
                "V",
                length,
                "\">x</script>",
            )
        },
    },
    TagShape {
        named: "an encoded script that names its language last",
        page: |length| {
            filled(
                "<script ",
                "defer=1 ",
                length,
                &format!("{ENCODED}{CLOSED}"),
            )
        },
    },
    TagShape {
        named: "an encoded script that names its language again and again",
        page: |length| filled("<script ", ENCODED, length, CLOSED),
    },
    TagShape {
        named: "an encoded script never closed",
        page: |length| filled(&format!("<script {ENCODED}"), "b=c ", length, ""),
    },
    TagShape {
        named: "a script that names no language",
        page: |length| filled("<script ", "b ", length, CLOSED),
    },
    TagShape {
        named: "a link that names its address again and again",
        page: |length| filled("<a ", "href=\"http://a.example/b\" ", length, ">x</a>"),
    },
    TagShape {
        named: "an element of every byte above ASCII",
        page: |length| {
            filled(
                &format!("<script {ENCODED}"),
                "\u{e9}=\u{3002}&eacute; ",
                length,
                CLOSED,
            )
        },
    },
];

#[test]
fn what_is_held_of_one_tag_is_charged_however_long_the_tag_is() {
    let _alone = MEASURED_ALONE
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    let mut over = Vec::new();
    for tag in TAGS {
        for doubling in 0..DOUBLINGS {
            let page = (tag.page)(SMALLEST_TAG << doubling);
            let view = first_view_within(page.as_bytes(), None);
            println!(
                "{}, {} bytes: {} beside {} charged",
                tag.named,
                page.len(),
                view.most_beside_what_is_charged,
                view.most_charged_to_the_reading
            );
            if view.most_beside_what_is_charged > HELD_BESIDE_THE_SETTING {
                over.push((tag.named, page.len(), view.most_beside_what_is_charged));
            }
        }
    }
    assert_eq!(over, Vec::new());
}

#[test]
fn what_is_held_of_a_page_of_one_tag_is_at_most_twice_the_page() {
    let _alone = MEASURED_ALONE
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    for tag in TAGS {
        let page = (tag.page)(SMALLEST_TAG);
        let view = first_view_within(page.as_bytes(), None);
        let held = usize::try_from(view.most_charged_to_the_reading).unwrap();
        assert!(
            held <= 2 * page.len(),
            "{}: {held} bytes for a page of {}",
            tag.named,
            page.len()
        );
    }
}

#[test]
fn a_tag_is_written_again_whole_or_the_limit_is_named_at_every_small_amount_of_memory() {
    const SMALL_TAG: usize = 600;
    const SMALL_TAG_BYTES: u64 = 600;
    let _alone = MEASURED_ALONE
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    for tag in TAGS {
        let page = (tag.page)(SMALL_TAG);
        let whole = first_view_within(page.as_bytes(), None);
        assert!(!whole.names_the_limit, "{}", tag.named);
        for most in 0..=whole.most_charged_to_the_reading.max(4 * SMALL_TAG_BYTES) {
            let view = first_view_within(page.as_bytes(), Some(most));
            assert!(view.most_charged_to_the_reading <= most, "{}", tag.named);
            assert_eq!(
                view.bytes == whole.bytes,
                !view.names_the_limit,
                "{} within {most} bytes",
                tag.named
            );
        }
    }
}

struct ArgumentRead {
    source: String,
    name: usize,
    value: usize,
}

impl ArgumentRead {
    fn of(source: impl Into<String>, name: usize, value: usize) -> Self {
        Self {
            source: source.into(),
            name,
            value,
        }
    }

    fn bytes_that_always_sufficed(&self) -> u64 {
        const FOR_AN_ARGUMENT: usize = 112;
        const FOR_EACH_TEXT_OF_IT: usize = 16;
        let texts = [self.name, self.value];
        let held = texts
            .into_iter()
            .filter(|length| *length > 0)
            .map(|length| length + FOR_EACH_TEXT_OF_IT)
            .sum::<usize>();
        u64::try_from(FOR_AN_ARGUMENT + held).unwrap()
    }
}

fn arguments_of_every_form() -> Vec<ArgumentRead> {
    let long = |length: usize| format!("a=\"{}\" ", "V".repeat(length));
    vec![
        ArgumentRead::of("b ", 1, 0),
        ArgumentRead::of("defer=1 ", 5, 1),
        ArgumentRead::of("a='B c' ", 1, 3),
        ArgumentRead::of("a='' ", 1, 0),
        ArgumentRead::of("a=\"&lt;x&#65;&amp;\" ", 1, 4),
        ArgumentRead::of(long(40), 1, 40),
        ArgumentRead::of(long(300), 1, 300),
        ArgumentRead::of(long(1000), 1, 1000),
        ArgumentRead::of(long(100_000), 1, 1022),
        ArgumentRead::of(format!("{} ", "n".repeat(700)), 700, 0),
    ]
}

fn generated_tags() -> Vec<Vec<ArgumentRead>> {
    const MOST_BYTES_OF_ROOM: u64 = 120 * 1024;
    const COUNTS: [usize; 11] = [1, 2, 3, 4, 6, 10, 17, 33, 50, 100, 700];
    let forms = arguments_of_every_form().len();
    let mut chosen: Vec<Vec<usize>> = COUNTS
        .into_iter()
        .flat_map(|count| (0..forms).map(move |form| vec![form; count]))
        .collect();
    let mut state = 0x9e37_79b9_7f4a_7c15_u64;
    let mut number = |below: usize| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        usize::try_from(state >> 33).unwrap() % below
    };
    for _ in 0..60 {
        let count = COUNTS[number(COUNTS.len())];
        let kinds = [number(forms), number(forms), number(forms)];
        chosen.push((0..count).map(|_| kinds[number(kinds.len())]).collect());
    }
    chosen
        .into_iter()
        .map(|tag| {
            tag.into_iter()
                .map(|form| arguments_of_every_form().swap_remove(form))
                .collect::<Vec<_>>()
        })
        .filter(|tag| room_that_always_sufficed(tag) <= MOST_BYTES_OF_ROOM)
        .collect()
}

fn room_that_always_sufficed(tag: &[ArgumentRead]) -> u64 {
    tag.iter()
        .chain([&ArgumentRead::of(
            ENCODED,
            "language".len(),
            "jscript.encode".len(),
        )])
        .map(ArgumentRead::bytes_that_always_sufficed)
        .sum()
}

#[test]
fn a_tag_is_whole_in_every_room_that_held_its_arguments_each_by_itself() {
    const ROOMS_TRIED_BELOW: u64 = 24;
    let _alone = MEASURED_ALONE
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    let tags = generated_tags();
    assert!(tags.len() > 100, "{}", tags.len());
    let mut cut_below = 0;
    for (number, tag) in tags.iter().enumerate() {
        let arguments: String = tag
            .iter()
            .map(|argument| argument.source.as_str())
            .collect();
        let page = if number % 2 == 0 {
            format!("<html><script {ENCODED}{arguments}{CLOSED}")
        } else {
            format!("<html><script {arguments}{ENCODED}{CLOSED}")
        };
        let whole = first_view_within(page.as_bytes(), None);
        assert!(!whole.names_the_limit, "tag {number}");
        let sufficed = room_that_always_sufficed(tag);
        let across = usize::try_from(sufficed / ROOMS_TRIED_BELOW + 1).unwrap();
        let rooms = (0..sufficed * 2)
            .step_by(across)
            .chain([sufficed - 1, sufficed, sufficed + 1]);
        for room in rooms {
            let view = first_view_within(page.as_bytes(), Some(room));
            let is_whole = view.bytes == whole.bytes;
            assert!(view.most_charged_to_the_reading <= room, "tag {number}");
            assert_ne!(is_whole, view.names_the_limit, "tag {number} in {room}");
            assert!(
                is_whole || room < sufficed,
                "tag {number} of {} arguments is cut in {room} bytes, where {sufficed} sufficed",
                tag.len()
            );
            cut_below += u32::from(!is_whole);
        }
    }
    assert!(cut_below > 1000, "{cut_below}");
}

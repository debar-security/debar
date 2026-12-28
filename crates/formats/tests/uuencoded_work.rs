#![forbid(unsafe_code)]

use std::alloc::System;
use std::rc::Rc;
use std::sync::Mutex;

use cap::Cap;
use debar_formats::{
    BoundedMemory, ByteStore, CRYPTFF_FILES, ContextOfTheObject, DEFAULT_DEEPEST_RTF_OBJECT_DATA,
    DecoderHistoryHeld, ENCODED_BLOCKS, FormatModule, ModuleContext, ModuleError, Object,
    ProducedBytesHeld, Production, Room, StoreError, StoreFault, UUENCODED_FILES,
    WorkBeyondTheReference,
};
use debar_image::ObjectKind;
use debar_matching::WorkMeter;
use debar_platform::input::{InputError, ObjectBytes};

#[global_allocator]
static ALLOCATOR: Cap<System> = Cap::new(System, usize::MAX);
static MEASURED_ALONE: Mutex<()> = Mutex::new(());

const FEWEST_BYTES: usize = 1 << 16;
const DOUBLINGS: u32 = 6;
const MOST_UNITS_FOR_A_BYTE: u64 = 64;
const HELD_WHILE_DECODING: usize = 256 * 1024;
const MEMORY_GIVEN_FOR_THE_READING: usize = 256 * 1024;
const BASE64_BYTES_OF_A_LINE: usize = 76;

struct Counted;

struct Length(u64);

struct BeyondTheReference(WorkMeter);

impl WorkBeyondTheReference for BeyondTheReference {
    fn meter(&self) -> WorkMeter {
        self.0.clone()
    }
}

impl ByteStore for Counted {
    fn produce(&self) -> Result<Box<dyn Production>, StoreError> {
        Ok(Box::new(Length(0)))
    }

    fn memory_it_can_give_back(&self) -> u64 {
        0
    }

    fn give_back_memory(&self, _: u64) {}
}

impl Production for Length {
    fn write(&mut self, bytes: &[u8]) -> Result<(), StoreError> {
        self.0 = self
            .0
            .saturating_add(u64::try_from(bytes.len()).unwrap_or(u64::MAX));
        Ok(())
    }

    fn length(&self) -> u64 {
        self.0
    }

    fn read_back(&self, _: u64, _: &mut [u8]) -> Result<(), InputError> {
        Ok(())
    }

    fn kept_whole(&self) -> Result<(), &StoreFault> {
        Ok(())
    }

    fn finished(self: Box<Self>) -> Rc<dyn ObjectBytes> {
        Rc::new(*self)
    }
}

impl ObjectBytes for Length {
    fn length(&self) -> u64 {
        self.0
    }

    fn read_at(&self, _: u64, _: &mut [u8]) -> Result<(), InputError> {
        Ok(())
    }
}

fn opened(
    module: &dyn FormatModule,
    current_kind: ObjectKind,
    file: Vec<u8>,
    work: &WorkMeter,
    beyond: &BeyondTheReference,
) -> Result<usize, ModuleError> {
    let held = ProducedBytesHeld::default();
    let memory_given = u64::try_from(MEMORY_GIVEN_FOR_THE_READING).unwrap_or(u64::MAX);
    let mut context = ModuleContext::new(
        ContextOfTheObject {
            room: Room {
                scan_time_spent: false,
                largest_file: None,
                scan_bytes_left: None,
                files_left: None,
            },
            room_to_produce: u64::MAX,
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
            current_kind,
            text_normalised_in_pieces_of: None,
        },
        None,
        work.clone(),
        &held,
        &DecoderHistoryHeld::default(),
        &BoundedMemory::default(),
    )
    .keeping_produced_bytes_in(&Counted)
    .keeping_bytes_beyond_the_reference_in(&Counted)
    .reading_beyond_the_reference_within(BoundedMemory::bounded_by(Some(memory_given)))
    .metering_work_beyond_the_reference_by(beyond);
    let mut parts = module.open(Object::held(file, work.clone()), &mut context)?;
    let mut handed_on = 0usize;
    while parts.next(&mut context)?.is_some() {
        handed_on = handed_on.saturating_add(1);
    }
    Ok(handed_on)
}

fn limit_the_allocator(bytes: usize) -> Result<(), &'static str> {
    ALLOCATOR
        .set_limit(bytes)
        .map_err(|()| "more is already held")
}

fn repeated_to(length: usize, start: &[u8], repeated: &[u8]) -> Vec<u8> {
    start
        .iter()
        .chain(repeated.iter().cycle())
        .take(length)
        .copied()
        .collect()
}

fn hostile_texts(length: usize) -> Vec<(&'static str, Vec<u8>)> {
    let base64 = [vec![b'Q'; BASE64_BYTES_OF_A_LINE], b"\n".to_vec()].concat();
    let padded = [base64.as_slice(), b"QQ==\n"].concat();
    let begin: &[u8] = b"begin 644 a\n";
    let texts: [(&'static str, &[u8], &[u8]); 12] = [
        ("one block", begin, &[&[b'M'; 61][..], b"\n"].concat()),
        ("lines of a byte", begin, b"!!!!!\n"),
        ("blocks of a byte", b"", b"begin 644 a\n!!!!!\nend\n"),
        ("blocks of no data", b"", b"begin 644 a\nend\n"),
        ("beginnings", b"", begin),
        ("beginnings of nothing", b"", b"begin \n"),
        ("quoted beginnings", b"begin work\n", b"> begin 644 a\n"),
        ("quotes", b"begin work\n", b">"),
        (
            "quoted blocks",
            b"begin work\n",
            b"X begin 644 a\nX !!!!!\nX end\n",
        ),
        ("blank lines", begin, b"\n"),
        ("base64", b"begin-base64 644 a\n", &base64),
        (
            "base64 padded in every line",
            b"begin-base64 644 a\n",
            &padded,
        ),
    ];
    texts
        .into_iter()
        .map(|(case, start, repeated)| (case, repeated_to(length, start, repeated)))
        .collect()
}

#[test]
fn decoding_every_block_costs_work_in_step_with_the_text_and_memory_that_does_not_grow()
-> Result<(), Box<dyn std::error::Error>> {
    let _alone = MEASURED_ALONE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    for doubling in 0..DOUBLINGS {
        let length = FEWEST_BYTES << doubling;
        let encrypted = repeated_to(length, b"\xb6\xb9\xac\xae\xfe\xff\xff\xff", b"x");
        let first_block: &dyn FormatModule = &UUENCODED_FILES;
        let every_block: &dyn FormatModule = &ENCODED_BLOCKS;
        let cryptff: &dyn FormatModule = &CRYPTFF_FILES;
        let one_block = repeated_to(length, b"begin 644 a\n", &[&[b'M'; 61][..], b"\n"].concat());
        let texts = hostile_texts(length)
            .into_iter()
            .map(|(case, text)| (case, every_block, ObjectKind::Uuencoded, text));
        let of_other_modules = [
            (
                "a first block",
                first_block,
                ObjectKind::Uuencoded,
                one_block,
            ),
            ("cryptff", cryptff, ObjectKind::CryptFf, encrypted),
        ];
        for (case, module, kind, file) in texts.chain(of_other_modules) {
            let work = WorkMeter::unlimited();
            let beyond = BeyondTheReference(WorkMeter::unlimited());
            limit_the_allocator(
                ALLOCATOR
                    .allocated()
                    .saturating_add(HELD_WHILE_DECODING)
                    .saturating_add(MEMORY_GIVEN_FOR_THE_READING),
            )?;
            let handed_on = opened(module, kind, file, &work, &beyond);
            limit_the_allocator(usize::MAX)?;

            handed_on.map_err(|error| format!("{case}: {error:?}"))?;
            let spent = work.spent().saturating_add(beyond.0.spent());
            let bytes = u64::try_from(length)?;
            assert!(
                spent >= bytes / 256,
                "{case}: {spent} units for {length} bytes"
            );
            assert!(
                spent <= bytes.saturating_mul(MOST_UNITS_FOR_A_BYTE),
                "{case}: {spent} units for {length} bytes"
            );
        }
    }
    Ok(())
}

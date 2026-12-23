#![forbid(unsafe_code)]

#[path = "../../../acceptance/src/szdd_file.rs"]
#[allow(dead_code)]
mod szdd_file;

use std::alloc::System;
use std::rc::Rc;
use std::sync::Mutex;

use cap::Cap;
use debar_formats::{
    BoundedMemory, ByteStore, ContextOfTheObject, DEFAULT_DEEPEST_RTF_OBJECT_DATA,
    DecoderHistoryHeld, FormatModule, ModuleContext, ModuleError, Object, ProducedBytesHeld,
    Production, Room, SZDD_FILES, StoreError, StoreFault, WorkBeyondTheReference,
};
use debar_image::ObjectKind;
use debar_matching::WorkMeter;
use debar_platform::input::{InputError, ObjectBytes};
use szdd_file::{NO_LETTER, Token, data_of, szdd_file};

#[global_allocator]
static ALLOCATOR: Cap<System> = Cap::new(System, usize::MAX);
static MEASURED_ALONE: Mutex<()> = Mutex::new(());

const FEWEST_TOKENS: usize = 1 << 13;
const DOUBLINGS: u32 = 6;
const MOST_UNITS_FOR_A_TOKEN: usize = 6;
const HELD_WHILE_UNPACKING: usize = 160 * 1024;
const UNITS_FOR_A_GROUP_AND_ITS_PIECE: u64 = 256;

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

fn opened(file: Vec<u8>, work: &WorkMeter) -> Result<usize, ModuleError> {
    opened_with(file, work, None)
}

fn opened_with(
    file: Vec<u8>,
    work: &WorkMeter,
    beyond: Option<&BeyondTheReference>,
) -> Result<usize, ModuleError> {
    let held = ProducedBytesHeld::default();
    let context = ModuleContext::new(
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
            current_kind: ObjectKind::MicrosoftSzdd,
            text_normalised_in_pieces_of: None,
        },
        None,
        work.clone(),
        &held,
        &DecoderHistoryHeld::default(),
        &BoundedMemory::default(),
    )
    .keeping_produced_bytes_in(&Counted);
    let mut context = match beyond {
        Some(beyond) => context
            .keeping_bytes_beyond_the_reference_in(&Counted)
            .reading_beyond_the_reference_within(BoundedMemory::default())
            .metering_work_beyond_the_reference_by(beyond),
        None => context,
    };
    let mut readings = SZDD_FILES.open(Object::held(file, work.clone()), &mut context)?;
    let mut handed_on = 0usize;
    while readings.next(&mut context)?.is_some() {
        handed_on = handed_on.saturating_add(1);
    }
    Ok(handed_on)
}

fn limit_the_allocator(bytes: usize) -> Result<(), &'static str> {
    ALLOCATOR
        .set_limit(bytes)
        .map_err(|()| "more is already held")
}

fn hostile_files(tokens: usize) -> [(&'static str, Vec<u8>); 5] {
    let literal = Token::Literal(b'x');
    let packed = |repeated: Token| {
        data_of(
            &std::iter::once(literal)
                .chain(std::iter::repeat_n(repeated, tokens))
                .collect::<Vec<_>>(),
        )
    };
    let literals = packed(literal);
    let copies = packed(Token::Copy {
        back: 1,
        length: 18,
    });
    [
        ("literals", szdd_file(NO_LETTER, u32::MAX, &literals)),
        ("copies", szdd_file(NO_LETTER, u32::MAX, &copies)),
        ("tiny declared length", szdd_file(NO_LETTER, 1, &literals)),
        ("declared empty", szdd_file(NO_LETTER, 0, &copies)),
        (
            "filled up",
            szdd_file(
                NO_LETTER,
                1,
                &[&[1, b'x'], vec![0; tokens].as_slice()].concat(),
            ),
        ),
    ]
}

#[test]
fn unpacking_an_szdd_file_costs_work_in_step_with_its_length_and_memory_that_does_not_grow()
-> Result<(), Box<dyn std::error::Error>> {
    let _alone = MEASURED_ALONE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    for doubling in 0..DOUBLINGS {
        let tokens = FEWEST_TOKENS << doubling;
        for (case, file) in hostile_files(tokens) {
            let work = WorkMeter::unlimited();
            limit_the_allocator(ALLOCATOR.allocated().saturating_add(HELD_WHILE_UNPACKING))?;
            let handed_on = opened(file, &work);
            limit_the_allocator(usize::MAX)?;

            assert_eq!(
                handed_on.map_err(|error| format!("{error:?}"))?,
                1,
                "{case}"
            );
            let most = u64::try_from(tokens.saturating_mul(MOST_UNITS_FOR_A_TOKEN))?;
            let fewest_for_a_token = match case {
                "literals" => 1,
                "copies" => 4,
                _ => 0,
            };
            assert!(
                work.spent() >= u64::try_from(tokens.saturating_mul(fewest_for_a_token))?,
                "{case}: {} units for {tokens} tokens",
                work.spent()
            );
            assert!(
                work.spent() <= most,
                "{case}: {} units for {tokens} tokens",
                work.spent()
            );
        }
    }
    Ok(())
}

#[test]
fn unpacking_an_szdd_file_stops_within_one_piece_of_where_its_work_runs_out() {
    let _alone = MEASURED_ALONE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    for (case, file) in hostile_files(FEWEST_TOKENS) {
        let unlimited = WorkMeter::unlimited();
        assert!(matches!(opened(file.clone(), &unlimited), Ok(1)), "{case}");
        for part in 1..8 {
            let allowed = unlimited.spent().saturating_mul(part) / 8;
            let work = WorkMeter::allowing(allowed);
            assert!(
                matches!(
                    opened(file.clone(), &work),
                    Err(ModuleError::Input(InputError::WorkSpent))
                ),
                "{case}: {part} eighths of the work"
            );
            assert!(
                work.spent() <= allowed.saturating_add(UNITS_FOR_A_GROUP_AND_ITS_PIECE),
                "{case}: {} units spent where {allowed} were allowed",
                work.spent()
            );
        }
    }
}

#[test]
fn what_only_debar_unpacks_is_paid_for_beyond_the_references_work() {
    let _alone = MEASURED_ALONE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let packed = data_of(&vec![Token::Literal(b'x'); FEWEST_TOKENS]);
    let declared = u32::try_from(FEWEST_TOKENS).unwrap_or(u32::MAX);
    for (letter, paid_beyond) in [(NO_LETTER, false), (b'e', true)] {
        let work = WorkMeter::unlimited();
        let beyond = BeyondTheReference(WorkMeter::unlimited());
        let handed_on = opened_with(szdd_file(letter, declared, &packed), &work, Some(&beyond));

        assert!(matches!(handed_on, Ok(1)), "letter {letter}");
        let unpacking = u64::try_from(FEWEST_TOKENS).unwrap_or(u64::MAX);
        assert_eq!(
            beyond.0.spent() >= unpacking,
            paid_beyond,
            "letter {letter}"
        );
        assert_eq!(work.spent() >= unpacking, !paid_beyond, "letter {letter}");
    }
}

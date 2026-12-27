#![forbid(unsafe_code)]
#![no_main]

use std::alloc::System;

use cap::Cap;
use debar_formats::{
    BoundedMemory, ContextOfTheObject, DEFAULT_DEEPEST_RTF_OBJECT_DATA, DecoderHistoryHeld, Fact,
    FormatModule, ModuleContext, ModuleError, ModuleOutput, Object, PACKED_EXECUTABLES,
    ProducedBytesHeld, RIFF_FILES, Room,
};
use debar_image::ObjectKind;
use debar_matching::WorkMeter;
use debar_platform::input::InputError;

#[global_allocator]
static ALLOCATOR: Cap<System> = Cap::new(System, usize::MAX);

const MEMORY_BOUND_BYTES: usize = 4 * 1024 * 1024;
const MOST_INFECTORS_NAMED: usize = 4;
const WORK_BEYOND_THE_LENGTH: u64 = 64 * 1024;
const WORK_FOR_A_BYTE: u64 = 16;
const CONTENTS_AT: usize = 0x400;
const CHOICES: usize = 16;

fn context_for(kind: ObjectKind, work: &WorkMeter) -> ModuleContext<'static> {
    ModuleContext::new(
        ContextOfTheObject {
            room: Room {
                scan_time_spent: false,
                largest_file: None,
                scan_bytes_left: None,
                files_left: None,
            },
            room_to_produce: 0,
            largest_decoder_history: 0,
            most_files: None,
            deepest_level: 16,
            most_decoded_script_bytes: None,
            largest_page_normalised: None,
            largest_page_without_tags: None,
            largest_text_normalised: None,
            largest_vba_module: None,
            deepest_rtf_object_data: DEFAULT_DEEPEST_RTF_OBJECT_DATA,
            found_inside_another: false,
            facts_wanted: false,
            records_wanted: false,
            current_kind: kind,
            text_normalised_in_pieces_of: None,
        },
        None,
        work.clone(),
        &ProducedBytesHeld::default(),
        &DecoderHistoryHeld::default(),
        &BoundedMemory::default(),
    )
}

#[expect(clippy::expect_used)]
fn put(bytes: &mut [u8], at: usize, field: &[u8]) {
    bytes
        .get_mut(at..at.saturating_add(field.len()))
        .expect("the field lies within the header")
        .copy_from_slice(field);
}

fn animated_cursor(big: bool, chunks: &[u8]) -> Vec<u8> {
    let tag: &[u8] = if big { b"RIFX" } else { b"RIFF" };
    [tag, &[0; 4], b"ACON", chunks].concat()
}

fn executable(choices: [u8; CHOICES], contents: &[u8]) -> Vec<u8> {
    let [
        code_pages,
        body_low,
        body_high,
        entered_low,
        entered_high,
        body_pages,
        flags,
        library,
        ..,
    ] = choices;
    let code_bytes = u32::from(code_pages).saturating_mul(0x200);
    let body_at = code_bytes.saturating_add(0x600);
    let body_flags: u32 = if flags & 1 == 0 {
        0xe000_0060
    } else {
        0xe000_0020
    };
    let in_memory = u32::from(u16::from_le_bytes([body_low, body_high]))
        .saturating_add(u32::from(flags >> 1 & 1) << 16);
    let entered_at = u32::from(u16::from_le_bytes([entered_low, entered_high]));
    let mut bytes = vec![0u8; CONTENTS_AT];
    put(&mut bytes, 0, b"MZ");
    put(&mut bytes, 0x3c, &0x80u32.to_le_bytes());
    put(&mut bytes, 0x80, b"PE\0\0\x4c\x01\x03\0");
    put(&mut bytes, 0x94, &0xe0u16.to_le_bytes());
    put(&mut bytes, 0x96, &[2, library & 0x20 | 1]);
    put(&mut bytes, 0x98, &0x10bu16.to_le_bytes());
    for (at, field) in [
        (16, entered_at.saturating_add(0x20_0000)),
        (32, 0x1000),
        (36, 0x200),
        (60, 0x400),
        (68, 2),
        (72, 0x10_0000),
        (92, 16),
    ] {
        put(
            &mut bytes,
            0x98usize.saturating_add(at),
            &field.to_le_bytes(),
        );
    }
    let between_at = code_bytes.saturating_add(0x400);
    let body_bytes = u32::from(body_pages).saturating_mul(0x200);
    for (index, section) in [
        [code_bytes, 0x1000, code_bytes, 0x400, 0x6000_0020],
        [0x200, 0x10_0000, 0x200, between_at, 0x6000_0020],
        [in_memory, 0x20_0000, body_bytes, body_at, body_flags],
    ]
    .into_iter()
    .enumerate()
    {
        let entry = 0x178usize.saturating_add(index.saturating_mul(40));
        for (at, field) in [8usize, 12, 16, 20, 36].into_iter().zip(section) {
            put(&mut bytes, entry.saturating_add(at), &field.to_le_bytes());
        }
    }
    bytes.extend_from_slice(contents);
    bytes
}

#[expect(clippy::panic)]
fn alerts_in(
    module: &dyn FormatModule,
    kind: ObjectKind,
    file: &[u8],
    work: &WorkMeter,
) -> Option<usize> {
    let mut context = context_for(kind, work);
    let mut alerts = 0usize;
    let mut run = || -> Result<(), ModuleError> {
        let mut parts = module.open(Object::borrowed(&file, work.clone()), &mut context)?;
        while let Some(output) = parts.next(&mut context)? {
            if matches!(
                output,
                ModuleOutput::Fact(Fact::MarksOf(_) | Fact::CursorHeaderOfAnotherSize)
            ) {
                alerts = alerts.saturating_add(1);
            }
        }
        Ok(())
    };
    match run() {
        Ok(()) => Some(alerts),
        Err(ModuleError::Input(InputError::WorkSpent)) => None,
        Err(error) => panic!("bytes in memory are read: {error:?}"),
    }
}

#[expect(clippy::unwrap_used)]
fn set_memory_limit(bytes: usize) {
    ALLOCATOR.set_limit(bytes).unwrap();
}

fn fuzzed(input: &[u8]) {
    let Some((choices, contents)) = input.split_first_chunk::<CHOICES>() else {
        return;
    };
    let is_an_executable = choices.last().is_some_and(|choice| choice & 1 == 1);
    let (module, kind, file, most): (&dyn FormatModule, _, _, _) = if is_an_executable {
        (
            &PACKED_EXECUTABLES,
            ObjectKind::WindowsExecutable,
            executable(*choices, contents),
            MOST_INFECTORS_NAMED,
        )
    } else {
        let big = choices.first().is_some_and(|choice| choice & 1 == 1);
        (
            &RIFF_FILES,
            ObjectKind::Riff,
            animated_cursor(big, contents),
            1,
        )
    };
    set_memory_limit(ALLOCATOR.allocated().saturating_add(MEMORY_BOUND_BYTES));
    let work = WorkMeter::unlimited();
    let alerts = alerts_in(module, kind, &file, &work);
    assert!(alerts.is_some_and(|alerts| alerts <= most));
    let length = u64::try_from(file.len()).unwrap_or(u64::MAX);
    let most_work = length
        .saturating_mul(WORK_FOR_A_BYTE)
        .saturating_add(WORK_BEYOND_THE_LENGTH);
    assert!(work.spent() <= most_work);
    let half = WorkMeter::allowing(work.spent() / 2);
    let within_half = alerts_in(module, kind, &file, &half);
    assert!(within_half.is_none() || within_half == alerts);
    set_memory_limit(usize::MAX);
}

#[allow(clippy::disallowed_types)]
mod entry {
    libfuzzer_sys::fuzz_target!(|data: &[u8]| super::fuzzed(data));
}

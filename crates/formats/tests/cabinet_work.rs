#![forbid(unsafe_code)]
#![allow(clippy::arithmetic_side_effects)]

#[allow(dead_code)]
#[path = "../../../acceptance/src/lzx_compression.rs"]
mod lzx_compression;
#[path = "../../../acceptance/src/cabinet/mszip_frames.rs"]
mod mszip_frames;
#[path = "../../../acceptance/src/prefix_code_lengths.rs"]
mod prefix_code_lengths;
mod repeated_strings {
    pub struct Matcher<'c>(&'c [u8]);

    impl<'c> Matcher<'c> {
        pub const fn new(contents: &'c [u8], _start: usize, _farthest: usize) -> Self {
            Self(contents)
        }

        pub fn longest(&self, at: usize, most: usize) -> (usize, usize) {
            (self.length_at(at, 1, most), 1)
        }

        pub fn length_at(&self, at: usize, offset: usize, most: usize) -> usize {
            let Some(earlier) = at.checked_sub(offset) else {
                return 0;
            };
            self.0
                .iter()
                .skip(at)
                .zip(self.0.iter().skip(earlier))
                .take(most)
                .take_while(|(next, before)| next == before)
                .count()
        }

        #[allow(clippy::unused_self, clippy::needless_pass_by_ref_mut)]
        pub const fn remember(&mut self, _at: usize) {}
    }
}
#[path = "work_budget/stopping.rs"]
mod stopping;

use std::alloc::System;
use std::cell::{Cell, RefCell};
use std::rc::Rc;

use cap::Cap;
use debar_formats::{
    ByteStore, CABINET_ARCHIVES, ContextOfTheObject, DEFAULT_DEEPEST_RTF_OBJECT_DATA,
    DecoderHistoryHeld, FormatModule, Limit, ModuleContext, ModuleError, ModuleOutput, Object,
    PartBytes, ProducedBytesHeld, Production, Reached, Room, SolidBlocksKept, StoreError,
    StoreFault,
};
use debar_image::ObjectKind;
use debar_matching::{Codec, Decoded, DecodingWork, WorkMeter};
use debar_platform::input::{InputError, ObjectBytes};
use lzx_compression::{LzxBlocks, LzxSettings, lzx_copying_from_a_loaded_offset, lzx_frames};
use mszip_frames::mszip_deflated;
use stopping::{Walk, assert_the_work_budget_stops_inside_the_entry};

#[global_allocator]
static ALLOCATOR: Cap<System> = Cap::new(System, usize::MAX);
static MEASURING_THE_ALLOCATOR: std::sync::Mutex<()> = std::sync::Mutex::new(());

type Outcome = Result<(), Box<dyn std::error::Error>>;
type Built = Result<Vec<u8>, Box<dyn std::error::Error>>;

const SIGNATURE: &[u8] = b"MSCF";
const HEADER_BYTES: usize = 36;
const FOLDER_BYTES: usize = 8;
const FILE_ENTRY_BYTES: usize = 18;
const FILE_NAME: &[u8] = b"f\0";
const BLOCK_HEADER_BYTES: usize = 8;
const DEFAULT_DECODER_HISTORY: u64 = 64 * 1024 * 1024;
const STORED: u16 = 0;
const MSZIP: u16 = 1;
const MSZIP_MARK: &[u8] = b"CK";
const BLOCK_DATA_BYTES: usize = 32 * 1024;
const STORED_BLOCKS: usize = 128;
const ENTRIES: usize = 400;
const ALLOCATED_FOR_THE_CATALOGUE: usize = 256 * 1024;
const ALLOCATED_FOR_EACH_ENTRY: usize = 1024;
const MSZIP_BLOCKS: usize = 16;
const RESTARTED_BLOCKS: usize = 3;
const ONE_BYTE_BLOCKS: usize = 4200;
const MSZIP_DECODER_HOLDS_AT_MOST: usize = 64 * 1024;
const HELD_FOR_THE_CATALOGUE_AND_ITS_STATE: usize = 8 * 1024;
const MALFORMED_FINAL_DEFLATE_BLOCK: u8 = 0b111;
const LARGEST_FILE_END: u32 = 32_768 * 65_535;
const FOLDER_INPUT_RUN_BYTES: usize = 4096;
const STORED_BLOCK_HEADER_BYTES: usize = 5;
const LONGEST_FILE_READ_FROM_ONE_BLOCK: usize = 4 * BLOCK_DATA_BYTES;

struct Member {
    offset: u32,
    length: u32,
}

struct Block {
    payload: Vec<u8>,
    decoded_length: usize,
}

fn added(terms: &[usize]) -> Result<usize, &'static str> {
    terms
        .iter()
        .try_fold(0usize, |total, term| total.checked_add(*term))
        .ok_or("the cabinet is larger than memory can address")
}

fn one_folder_cabinet(compression: u16, blocks: &[Block], members: &[Member]) -> Built {
    let files_at = added(&[HEADER_BYTES, FOLDER_BYTES])?;
    let data_at = added(&[
        files_at,
        FILE_ENTRY_BYTES
            .checked_mul(members.len())
            .ok_or("too many members")?,
    ])?;
    let block_bytes: Vec<usize> = blocks
        .iter()
        .map(|block| added(&[BLOCK_HEADER_BYTES, block.payload.len()]))
        .collect::<Result<_, _>>()?;
    let length = added(&[data_at, added(&block_bytes)?])?;
    let mut cabinet = Vec::with_capacity(length);
    cabinet.extend_from_slice(SIGNATURE);
    cabinet.extend_from_slice(&0u32.to_le_bytes());
    cabinet.extend_from_slice(&u32::try_from(length)?.to_le_bytes());
    cabinet.extend_from_slice(&0u32.to_le_bytes());
    cabinet.extend_from_slice(&u32::try_from(files_at)?.to_le_bytes());
    cabinet.extend_from_slice(&0u32.to_le_bytes());
    cabinet.extend_from_slice(&[3, 1]);
    cabinet.extend_from_slice(&1u16.to_le_bytes());
    cabinet.extend_from_slice(&u16::try_from(members.len())?.to_le_bytes());
    cabinet.extend_from_slice(&[0; 6]);
    cabinet.extend_from_slice(&u32::try_from(data_at)?.to_le_bytes());
    cabinet.extend_from_slice(&u16::try_from(blocks.len())?.to_le_bytes());
    cabinet.extend_from_slice(&compression.to_le_bytes());
    for member in members {
        cabinet.extend_from_slice(&member.length.to_le_bytes());
        cabinet.extend_from_slice(&member.offset.to_le_bytes());
        cabinet.extend_from_slice(&[0; 8]);
        cabinet.extend_from_slice(FILE_NAME);
    }
    for block in blocks {
        cabinet.extend_from_slice(&0u32.to_le_bytes());
        cabinet.extend_from_slice(&u16::try_from(block.payload.len())?.to_le_bytes());
        cabinet.extend_from_slice(&u16::try_from(block.decoded_length)?.to_le_bytes());
        cabinet.extend_from_slice(&block.payload);
    }
    Ok(cabinet)
}

const UNBOUNDED: Room = Room {
    scan_time_spent: false,
    largest_file: None,
    scan_bytes_left: None,
    files_left: None,
};

struct InMemory;

struct Kept(Vec<u8>);

impl ByteStore for InMemory {
    fn produce(&self) -> Result<Box<dyn Production>, StoreError> {
        Ok(Box::new(Kept(Vec::new())))
    }

    fn memory_it_can_give_back(&self) -> u64 {
        0
    }

    fn give_back_memory(&self, _bytes: u64) {}
}

impl Production for Kept {
    fn write(&mut self, bytes: &[u8]) -> Result<(), StoreError> {
        self.0.extend_from_slice(bytes);
        Ok(())
    }

    fn length(&self) -> u64 {
        self.0.as_slice().length()
    }

    fn read_back(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.0.as_slice().read_at(offset, into)
    }

    fn kept_whole(&self) -> Result<(), &StoreFault> {
        Ok(())
    }

    fn finished(self: Box<Self>) -> Rc<dyn ObjectBytes> {
        Rc::new(*self)
    }
}

impl ObjectBytes for Kept {
    fn length(&self) -> u64 {
        self.0.as_slice().length()
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.0.as_slice().read_at(offset, into)
    }
}

fn context(held: &ProducedBytesHeld) -> ModuleContext<'_> {
    context_within(held, UNBOUNDED)
}

fn context_within(held: &ProducedBytesHeld, room: Room) -> ModuleContext<'_> {
    context_holding_history(held, room, DEFAULT_DECODER_HISTORY)
}

fn context_holding_history(
    held: &ProducedBytesHeld,
    room: Room,
    largest_decoder_history: u64,
) -> ModuleContext<'_> {
    ModuleContext::new(
        ContextOfTheObject {
            room,
            room_to_produce: u64::MAX,
            most_files: None,
            deepest_level: 16,
            most_decoded_script_bytes: None,
            largest_page_normalised: None,
            largest_page_without_tags: None,
            largest_text_normalised: None,
            largest_vba_module: None,
            deepest_rtf_object_data: DEFAULT_DEEPEST_RTF_OBJECT_DATA,
            largest_decoder_history,
            found_inside_another: false,
            facts_wanted: false,
            records_wanted: false,
            current_kind: ObjectKind::MicrosoftCabinet,
            text_normalised_in_pieces_of: None,
        },
        None,
        WorkMeter::unlimited(),
        held,
        &DecoderHistoryHeld::default(),
        &debar_formats::BoundedMemory::default(),
    )
    .keeping_produced_bytes_in(&InMemory)
}

#[test]
fn entries_listed_back_and_forth_over_a_large_stored_folder_cost_each_a_step_per_block_not_per_run()
-> Outcome {
    let _measured_alone = MEASURING_THE_ALLOCATOR
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let last_byte = u32::try_from(
        STORED_BLOCKS
            .checked_mul(BLOCK_DATA_BYTES)
            .and_then(|end| end.checked_sub(1))
            .ok_or("the folder is larger than memory can address")?,
    )?;
    let members = (0..u32::try_from(ENTRIES)?)
        .map(|entry| Member {
            offset: if entry % 2 == 0 {
                last_byte.saturating_sub(entry)
            } else {
                entry
            },
            length: 1,
        })
        .collect::<Vec<_>>();
    let blocks = (0..STORED_BLOCKS)
        .map(|_| Block {
            payload: vec![b'x'; BLOCK_DATA_BYTES],
            decoded_length: BLOCK_DATA_BYTES,
        })
        .collect::<Vec<_>>();
    let cabinet = one_folder_cabinet(STORED, &blocks, &members)?;
    let held = ProducedBytesHeld::default();
    let object = Object::held(cabinet, WorkMeter::unlimited());
    let before = ALLOCATOR.total_allocated();
    let mut files = CABINET_ARCHIVES.open(object, &mut context(&held))?;
    let mut parts = 0usize;
    while let Some(output) = files.next(&mut context(&held))? {
        if matches!(output, ModuleOutput::Part(_)) {
            parts = parts.saturating_add(1);
        }
    }
    let allocated = ALLOCATOR.total_allocated().saturating_sub(before);

    assert_eq!(parts, ENTRIES, "every one-byte file is extracted");
    let bound = ENTRIES
        .checked_mul(ALLOCATED_FOR_EACH_ENTRY)
        .and_then(|entries| entries.checked_add(ALLOCATED_FOR_THE_CATALOGUE))
        .ok_or("the bound is larger than memory can address")?;
    assert!(
        allocated <= bound,
        "walking {ENTRIES} entries over {STORED_BLOCKS} blocks allocated {allocated} bytes, more than {bound}"
    );
    Ok(())
}

fn varied_words(length: usize, seed: u64) -> Vec<u8> {
    const WORDS: [&[u8]; 10] = [
        b"cabinet", b"folder", b"frame", b"member", b"block", b"history", b"window", b"deflate",
        b"table", b"code",
    ];
    let mut state = seed | 1;
    let mut text = Vec::with_capacity(length.saturating_add(16));
    while text.len() < length {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        if let Some(word) = WORDS.get(usize::try_from(state % 10).unwrap_or(0)) {
            text.extend_from_slice(word);
        }
        text.push(b' ');
    }
    text.truncate(length);
    text
}

fn mszip_cabinet_of_one_large_member() -> Built {
    let mut blocks = Vec::new();
    for block in 0..MSZIP_BLOCKS {
        let decoded = varied_words(BLOCK_DATA_BYTES, u64::try_from(block)?.saturating_add(3));
        let deflated = mszip_deflated(&decoded)?;
        if deflated.len() >= decoded.len() {
            return Err("each frame of the large member is compressed, not stored".into());
        }
        blocks.push(Block {
            payload: [MSZIP_MARK, deflated.as_slice()].concat(),
            decoded_length: BLOCK_DATA_BYTES,
        });
    }
    let length = MSZIP_BLOCKS
        .checked_mul(BLOCK_DATA_BYTES)
        .ok_or("the member is larger than memory can address")?;
    one_folder_cabinet(
        MSZIP,
        &blocks,
        &[Member {
            offset: 0,
            length: u32::try_from(length)?,
        }],
    )
}

#[test]
fn a_cabinet_entry_is_handed_on_before_its_file_is_decoded() -> Outcome {
    let _measured_alone = MEASURING_THE_ALLOCATOR
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let cabinet = mszip_cabinet_of_one_large_member()?;
    let held = ProducedBytesHeld::default();

    let work = WorkMeter::unlimited();
    let mut files = CABINET_ARCHIVES.open(
        Object::held(cabinet.clone(), work.clone()),
        &mut context(&held),
    )?;
    let first = files.next(&mut context(&held))?;
    let spent_on_the_entry = work.spent();
    let second = files.next(&mut context(&held))?;
    assert!(matches!(first, Some(ModuleOutput::Entry(_))));
    assert!(matches!(second, Some(ModuleOutput::Part(_))));
    assert!(
        spent_on_the_entry.saturating_add(1) < work.spent(),
        "the entry was handed on after {spent_on_the_entry} units, its file after {}",
        work.spent()
    );

    let mut files = CABINET_ARCHIVES.open(
        Object::held(
            cabinet,
            WorkMeter::allowing(spent_on_the_entry.saturating_add(1)),
        ),
        &mut context(&held),
    )?;
    assert!(matches!(
        files.next(&mut context(&held))?,
        Some(ModuleOutput::Entry(_))
    ));
    assert!(matches!(
        files.next(&mut context(&held)),
        Err(ModuleError::Input(InputError::WorkSpent))
    ));
    Ok(())
}

struct FirstReadsKept<'b> {
    bytes: &'b [u8],
    read_first: RefCell<Vec<bool>>,
    read_again_unread: RefCell<Vec<u64>>,
}

impl<'b> FirstReadsKept<'b> {
    fn of(bytes: &'b [u8]) -> Self {
        Self {
            bytes,
            read_first: RefCell::new(vec![false; bytes.len()]),
            read_again_unread: RefCell::new(Vec::new()),
        }
    }

    fn offsets(offset: u64, into: &[u8]) -> std::ops::Range<usize> {
        let start = usize::try_from(offset).unwrap_or(usize::MAX);
        start..start.saturating_add(into.len())
    }
}

impl ObjectBytes for FirstReadsKept<'_> {
    fn length(&self) -> u64 {
        self.bytes.length()
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.bytes.read_at(offset, into)?;
        let mut read_first = self.read_first.borrow_mut();
        for at in Self::offsets(offset, into) {
            if let Some(read) = read_first.get_mut(at) {
                *read = true;
            }
        }
        Ok(())
    }

    fn read_again_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.bytes.read_at(offset, into)?;
        let read_first = self.read_first.borrow();
        let mut unread = self.read_again_unread.borrow_mut();
        for at in Self::offsets(offset, into) {
            if !read_first.get(at).copied().unwrap_or(false) {
                unread.push(u64::try_from(at).unwrap_or(u64::MAX));
            }
        }
        Ok(())
    }
}

fn incompressible(length: usize, seed: u64) -> Vec<u8> {
    let mut state = seed | 1;
    (0..length)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state.to_le_bytes()[0]
        })
        .collect()
}

fn mszip_cabinet_read_again_from_its_start() -> Built {
    let mut blocks = Vec::new();
    for block in 0..RESTARTED_BLOCKS {
        let decoded = incompressible(BLOCK_DATA_BYTES, u64::try_from(block)?.saturating_add(7));
        blocks.push(Block {
            payload: [MSZIP_MARK, mszip_deflated(&decoded)?.as_slice()].concat(),
            decoded_length: BLOCK_DATA_BYTES,
        });
    }
    let first_block = u32::try_from(BLOCK_DATA_BYTES)?;
    one_folder_cabinet(
        MSZIP,
        &blocks,
        &[
            Member {
                offset: 0,
                length: first_block,
            },
            Member {
                offset: 0,
                length: first_block.saturating_mul(u32::try_from(RESTARTED_BLOCKS)?),
            },
        ],
    )
}

#[test]
fn a_folder_decoded_again_reads_for_the_first_time_every_byte_it_had_not_read() -> Outcome {
    let _measured_alone = MEASURING_THE_ALLOCATOR
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let cabinet = mszip_cabinet_read_again_from_its_start()?;
    let bytes = FirstReadsKept::of(&cabinet);
    let held = ProducedBytesHeld::default();
    let mut files = CABINET_ARCHIVES.open(
        Object::borrowed(&bytes, WorkMeter::unlimited()),
        &mut context(&held),
    )?;
    let mut parts = 0usize;
    while let Some(output) = files.next(&mut context(&held))? {
        if matches!(output, ModuleOutput::Part(_)) {
            parts = parts.saturating_add(1);
        }
    }

    assert_eq!(parts, 2, "both files are extracted");
    let unread = bytes.read_again_unread.borrow();
    assert!(
        unread.is_empty(),
        "{} bytes were read again without having been read, the first at {:?}",
        unread.len(),
        unread.first()
    );
    Ok(())
}

#[test]
fn an_mszip_decoder_over_blocks_of_one_byte_holds_no_more_than_one_decoder_is_allowed() -> Outcome {
    let _measured_alone = MEASURING_THE_ALLOCATOR
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let blocks = MSZIP_MARK
        .iter()
        .copied()
        .chain(std::iter::repeat_n(
            MALFORMED_FINAL_DEFLATE_BLOCK,
            ONE_BYTE_BLOCKS,
        ))
        .map(|byte| Block {
            payload: vec![byte],
            decoded_length: 1,
        })
        .collect::<Vec<_>>();
    let cabinet = one_folder_cabinet(
        MSZIP,
        &blocks,
        &[
            Member {
                offset: 0,
                length: 1,
            },
            Member {
                offset: 1,
                length: 1,
            },
        ],
    )?;
    let held = ProducedBytesHeld::default();
    let object = Object::held(cabinet, WorkMeter::unlimited());
    let before = ALLOCATOR.allocated();
    let mut files = CABINET_ARCHIVES.open(object, &mut context(&held))?;
    let mut decoding = 0usize;
    while let Some(output) = files.next(&mut context(&held))? {
        if matches!(output, ModuleOutput::Part(_)) {
            drop(output);
            decoding = decoding.max(ALLOCATOR.allocated().saturating_sub(before));
        }
    }

    let bound = MSZIP_DECODER_HOLDS_AT_MOST
        .checked_add(HELD_FOR_THE_CATALOGUE_AND_ITS_STATE)
        .ok_or("the bound is larger than memory can address")?;
    assert!(decoding > 0, "a file was decoded");
    assert!(
        decoding <= bound,
        "decoding over {ONE_BYTE_BLOCKS} one-byte blocks held {decoding} bytes, more than {bound}"
    );
    Ok(())
}

fn walked(
    cabinet: Vec<u8>,
    work: WorkMeter,
    room: Room,
) -> Result<(usize, Vec<Reached>), ModuleError> {
    walked_holding_history(cabinet, work, room, DEFAULT_DECODER_HISTORY)
}

fn walked_holding_history(
    cabinet: Vec<u8>,
    work: WorkMeter,
    room: Room,
    largest_decoder_history: u64,
) -> Result<(usize, Vec<Reached>), ModuleError> {
    let held = ProducedBytesHeld::default();
    let mut opening = context_holding_history(&held, room, largest_decoder_history);
    let mut files = CABINET_ARCHIVES.open(Object::held(cabinet, work), &mut opening)?;
    let mut reached = opening.into_refusals();
    let mut parts = 0usize;
    loop {
        let mut walking = context_holding_history(&held, room, largest_decoder_history);
        let output = files.next(&mut walking);
        reached.extend(walking.into_refusals());
        match output? {
            Some(ModuleOutput::Part(_)) => parts = parts.saturating_add(1),
            Some(_) => {}
            None => return Ok((parts, reached)),
        }
    }
}

fn stored_blocks(count: usize) -> Vec<Block> {
    (0..count)
        .map(|_| Block {
            payload: vec![b'x'; BLOCK_DATA_BYTES],
            decoded_length: BLOCK_DATA_BYTES,
        })
        .collect()
}

#[test]
fn a_file_cut_to_nothing_at_the_largest_file_end_is_named_as_damage() -> Outcome {
    let _measured_alone = MEASURING_THE_ALLOCATOR
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let cabinet = one_folder_cabinet(
        STORED,
        &stored_blocks(1),
        &[Member {
            offset: LARGEST_FILE_END,
            length: 1,
        }],
    )?;

    let (parts, reached) = walked(cabinet, WorkMeter::unlimited(), UNBOUNDED)?;

    assert_eq!(parts, 0);
    assert!(
        reached.contains(&Reached::Silently(Limit::DamagedStructure)),
        "{reached:?}"
    );
    Ok(())
}

#[test]
fn the_file_count_limit_ends_a_cabinet_before_its_next_file_is_decoded() -> Outcome {
    let _measured_alone = MEASURING_THE_ALLOCATOR
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let cabinet = mszip_cabinet_of_one_large_member()?;
    let work = WorkMeter::unlimited();
    let mut files = CABINET_ARCHIVES.open(
        Object::held(cabinet.clone(), work.clone()),
        &mut context(&ProducedBytesHeld::default()),
    )?;
    files.next(&mut context(&ProducedBytesHeld::default()))?;
    let spent_on_the_entry = work.spent();
    let no_files_left = Room {
        files_left: Some(0),
        ..UNBOUNDED
    };

    let (parts, reached) = walked(
        cabinet,
        WorkMeter::allowing(spent_on_the_entry.saturating_add(1)),
        no_files_left,
    )?;

    assert_eq!(parts, 0);
    assert_eq!(reached, [Reached::Alerting(Limit::MostFiles)]);
    Ok(())
}

const LZX_WINDOW_15: u16 = 0x0f03;
const LZX_UNCOMPRESSED_BLOCK: u32 = 3;
const LZX_REPEATED_OFFSETS_AT_START: [u32; 3] = [1, 1, 1];
const INPUT_REQUEST_BYTES: usize = 4096;
const REQUESTS_READ_BEFORE_THE_FAILURE: usize = 3;
const BYTES_DECODED_FOR_A_UNIT: usize = 256;
const BYTES_READ_FOR_A_UNIT: usize = 1024;
const LZX_BYTES_BEFORE_THE_RAW_BYTES: usize = 16;

fn lzx_uncompressed_frame(raw: &[u8]) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let block_size = u32::try_from(raw.len())?;
    let header = (LZX_UNCOMPRESSED_BLOCK << 28) | (block_size << 4);
    let mut packed = Vec::with_capacity(raw.len().saturating_add(16));
    for word in [header >> 16, header & 0xffff] {
        packed.extend_from_slice(&u16::try_from(word)?.to_le_bytes());
    }
    for offset in LZX_REPEATED_OFFSETS_AT_START {
        packed.extend_from_slice(&offset.to_le_bytes());
    }
    packed.extend_from_slice(raw);
    Ok(packed)
}

struct BlocksUnreadablePast<'b> {
    bytes: &'b [u8],
    blocks_from: u64,
    readable_up_to: u64,
}

impl ObjectBytes for BlocksUnreadablePast<'_> {
    fn length(&self) -> u64 {
        self.bytes.length()
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        let end = offset.saturating_add(u64::try_from(into.len()).unwrap_or(u64::MAX));
        if offset >= self.blocks_from && end > self.readable_up_to {
            return Err(InputError::Unreadable {
                offset,
                reason: std::io::Error::other("the test makes these bytes unreadable"),
            });
        }
        self.bytes.read_at(offset, into)
    }
}

#[test]
fn lzx_bytes_decoded_before_an_input_error_are_charged_and_the_error_is_handed_on() -> Outcome {
    let _measured_alone = MEASURING_THE_ALLOCATOR
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let raw = incompressible(BLOCK_DATA_BYTES, 11);
    let payload = lzx_uncompressed_frame(&raw)?;
    let payload_length = payload.len();
    let cabinet = one_folder_cabinet(
        LZX_WINDOW_15,
        &[Block {
            payload,
            decoded_length: BLOCK_DATA_BYTES,
        }],
        &[Member {
            offset: 0,
            length: u32::try_from(BLOCK_DATA_BYTES)?,
        }],
    )?;
    let readable_payload = REQUESTS_READ_BEFORE_THE_FAILURE * INPUT_REQUEST_BYTES;
    let payload_at = cabinet.len().saturating_sub(payload_length);
    let bytes = BlocksUnreadablePast {
        bytes: &cabinet,
        blocks_from: u64::try_from(payload_at.saturating_sub(BLOCK_HEADER_BYTES))?,
        readable_up_to: u64::try_from(payload_at.saturating_add(readable_payload))?,
    };
    let work = WorkMeter::unlimited();
    let held = ProducedBytesHeld::default();
    let mut files =
        CABINET_ARCHIVES.open(Object::borrowed(&bytes, work.clone()), &mut context(&held))?;

    let ended = loop {
        match files.next(&mut context(&held)) {
            Ok(Some(_)) => {}
            Ok(None) => break None,
            Err(error) => break Some(error),
        }
    };

    assert!(
        matches!(
            ended,
            Some(ModuleError::Input(InputError::Unreadable { .. }))
        ),
        "the input error is handed on: {ended:?}"
    );
    let decoded_before_the_error = readable_payload
        .saturating_sub(INPUT_REQUEST_BYTES)
        .saturating_sub(LZX_BYTES_BEFORE_THE_RAW_BYTES);
    let charged_at_least = u64::try_from(
        (cabinet.len() / BYTES_READ_FOR_A_UNIT)
            .saturating_add(decoded_before_the_error / BYTES_DECODED_FOR_A_UNIT),
    )?;
    assert!(
        work.spent() >= charged_at_least,
        "{} units spent, fewer than the {charged_at_least} that reading the catalogue and decoding {decoded_before_the_error} bytes cost",
        work.spent()
    );
    Ok(())
}

const LZX_WINDOW_OF_2_MIB: u16 = 0x1503;
const FOLDER_SWITCHES: usize = 2000;
const UNITS_OF_WORK_FOR_AN_LZX_START_AT_LEAST: u64 = 8;

fn lzx_folders_without_data(folders: u16, members: &[(u16, Member)]) -> Built {
    let files_at = added(&[
        HEADER_BYTES,
        FOLDER_BYTES
            .checked_mul(usize::from(folders))
            .ok_or("too many folders")?,
    ])?;
    let length = added(&[
        files_at,
        FILE_ENTRY_BYTES
            .checked_mul(members.len())
            .ok_or("too many members")?,
    ])?;
    let mut cabinet = Vec::with_capacity(length);
    cabinet.extend_from_slice(SIGNATURE);
    cabinet.extend_from_slice(&0u32.to_le_bytes());
    cabinet.extend_from_slice(&u32::try_from(length)?.to_le_bytes());
    cabinet.extend_from_slice(&0u32.to_le_bytes());
    cabinet.extend_from_slice(&u32::try_from(files_at)?.to_le_bytes());
    cabinet.extend_from_slice(&0u32.to_le_bytes());
    cabinet.extend_from_slice(&[3, 1]);
    cabinet.extend_from_slice(&folders.to_le_bytes());
    cabinet.extend_from_slice(&u16::try_from(members.len())?.to_le_bytes());
    cabinet.extend_from_slice(&[0; 6]);
    for _ in 0..folders {
        cabinet.extend_from_slice(&u32::try_from(length)?.to_le_bytes());
        cabinet.extend_from_slice(&0u16.to_le_bytes());
        cabinet.extend_from_slice(&LZX_WINDOW_OF_2_MIB.to_le_bytes());
    }
    for (folder, member) in members {
        cabinet.extend_from_slice(&member.length.to_le_bytes());
        cabinet.extend_from_slice(&member.offset.to_le_bytes());
        cabinet.extend_from_slice(&folder.to_le_bytes());
        cabinet.extend_from_slice(&[0; 6]);
        cabinet.extend_from_slice(FILE_NAME);
    }
    Ok(cabinet)
}

fn switching_between_two_folders(switches: usize, length: u32) -> Built {
    let members = (0..switches)
        .map(|switch| (u16::from(switch % 2 == 1), Member { offset: 0, length }))
        .collect::<Vec<_>>();
    lzx_folders_without_data(2, &members)
}

fn work_spent_walking(cabinet: Vec<u8>) -> Result<u64, ModuleError> {
    let work = WorkMeter::unlimited();
    walked(cabinet, work.clone(), UNBOUNDED)?;
    Ok(work.spent())
}

#[test]
fn every_lzx_decoder_started_on_a_folder_switch_is_charged_so_switching_ends_within_the_work_budget()
-> Outcome {
    let _measured_alone = MEASURING_THE_ALLOCATOR
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let switching = switching_between_two_folders(FOLDER_SWITCHES, 1)?;
    let switching_twice_as_often = switching_between_two_folders(FOLDER_SWITCHES * 2, 1)?;

    let spent = work_spent_walking(switching.clone())?;
    let spent_twice_as_often = work_spent_walking(switching_twice_as_often)?;
    let budget_of_half_the_switches = spent / 2;
    let within_half = walked(
        switching,
        WorkMeter::allowing(budget_of_half_the_switches),
        UNBOUNDED,
    );

    let each_start = UNITS_OF_WORK_FOR_AN_LZX_START_AT_LEAST
        .checked_mul(u64::try_from(FOLDER_SWITCHES)?)
        .ok_or("the work is larger than a count can hold")?;
    assert!(
        spent >= each_start,
        "{FOLDER_SWITCHES} decoder starts were charged {spent} units, less than {each_start}"
    );
    assert!(
        spent_twice_as_often.saturating_sub(spent) >= each_start,
        "{FOLDER_SWITCHES} more starts were charged {} more units",
        spent_twice_as_often.saturating_sub(spent)
    );
    assert!(
        matches!(within_half, Err(ModuleError::Input(InputError::WorkSpent))),
        "switching folders within {budget_of_half_the_switches} units of work ended {:?}",
        within_half.map(|(parts, _)| parts)
    );
    Ok(())
}

#[test]
fn an_empty_file_starts_no_decoder_however_often_it_switches_folders() -> Outcome {
    let _measured_alone = MEASURING_THE_ALLOCATOR
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let switching = switching_between_two_folders(FOLDER_SWITCHES, 0)?;
    let before = ALLOCATOR.total_allocated();
    let (parts, reached) = walked(switching, WorkMeter::unlimited(), UNBOUNDED)?;
    let allocated = ALLOCATOR.total_allocated().saturating_sub(before);

    let bound = FOLDER_SWITCHES
        .checked_mul(ALLOCATED_FOR_EACH_ENTRY)
        .and_then(|entries| entries.checked_add(ALLOCATED_FOR_THE_CATALOGUE))
        .ok_or("the bound is larger than memory can address")?;
    assert_eq!(parts, 0, "an empty file hands on no bytes");
    assert!(reached.is_empty(), "empty files reached {reached:?}");
    assert!(
        allocated <= bound,
        "{FOLDER_SWITCHES} empty files over two LZX folders allocated {allocated} bytes, more than {bound}"
    );
    Ok(())
}

const FINAL_STORED_DEFLATE_BLOCK: u8 = 0b001;
const STORED_RUN_BYTES: u16 = 1000;

fn mszip_stored_run_missing(missing: usize) -> Built {
    let data = vec![b'r'; usize::from(STORED_RUN_BYTES)];
    let mut payload = MSZIP_MARK.to_vec();
    payload.push(FINAL_STORED_DEFLATE_BLOCK);
    payload.extend_from_slice(&STORED_RUN_BYTES.to_le_bytes());
    payload.extend_from_slice(&(!STORED_RUN_BYTES).to_le_bytes());
    payload.extend_from_slice(&data);
    payload.truncate(payload.len().saturating_sub(missing));
    one_folder_cabinet(
        MSZIP,
        &[Block {
            payload,
            decoded_length: usize::from(STORED_RUN_BYTES),
        }],
        &[Member {
            offset: 0,
            length: u32::from(STORED_RUN_BYTES),
        }],
    )
}

#[test]
fn an_mszip_stored_run_missing_its_last_bytes_is_handed_on_and_named_as_damage() -> Outcome {
    let _measured_alone = MEASURING_THE_ALLOCATOR
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let (whole_parts, whole_reached) = walked(
        mszip_stored_run_missing(0)?,
        WorkMeter::unlimited(),
        UNBOUNDED,
    )?;
    assert_eq!(whole_parts, 1);
    assert!(
        whole_reached.is_empty(),
        "a whole run reached {whole_reached:?}"
    );
    for missing in [1, 2] {
        let (parts, reached) = walked(
            mszip_stored_run_missing(missing)?,
            WorkMeter::unlimited(),
            UNBOUNDED,
        )?;
        assert_eq!(parts, 1, "{missing} bytes missing");
        assert!(
            reached.contains(&Reached::Silently(Limit::DamagedStructure)),
            "{missing} bytes missing reached {reached:?}"
        );
    }
    Ok(())
}

fn mszip_member_at(offset: u32, length: u32) -> Built {
    one_folder_cabinet(MSZIP, &stored_blocks(1), &[Member { offset, length }])
}

#[test]
fn a_file_crossing_the_largest_file_end_is_named_as_damage_whatever_else_stops_it() -> Outcome {
    let _measured_alone = MEASURING_THE_ALLOCATOR
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let last_byte = LARGEST_FILE_END
        .checked_sub(1)
        .ok_or("the largest file end has no last byte")?;
    let (_, crossing) = walked_holding_history(
        mszip_member_at(last_byte, 2)?,
        WorkMeter::unlimited(),
        UNBOUNDED,
        0,
    )?;
    let (_, within) = walked_holding_history(
        mszip_member_at(last_byte, 1)?,
        WorkMeter::unlimited(),
        UNBOUNDED,
        0,
    )?;

    assert!(
        crossing.contains(&Reached::Silently(Limit::LargestDecoderHistory))
            && crossing.contains(&Reached::Silently(Limit::DamagedStructure)),
        "a file crossing the largest file end reached {crossing:?}"
    );
    assert!(
        within.contains(&Reached::Silently(Limit::LargestDecoderHistory))
            && !within.contains(&Reached::Silently(Limit::DamagedStructure)),
        "a file ending at the largest file end reached {within:?}"
    );
    Ok(())
}

const LZX_WINDOW_OF_32_KIB: u16 = 0x0F03;
const RAW_BYTES: usize = 1000;
const RAW_BLOCKS: usize = 4;
const UNCOMPRESSED_LZX_BLOCK: u32 = 3;
const UNITS_OF_WORK_FOR_AN_LZX_BLOCK_AT_LEAST: u64 = 10;

struct LzxBits {
    words: Vec<u8>,
    pending: u32,
    count: u32,
}

impl LzxBits {
    const fn new() -> Self {
        Self {
            words: Vec::new(),
            pending: 0,
            count: 0,
        }
    }

    fn put(&mut self, value: u32, bits: u32) {
        for bit in (0..bits).rev() {
            let next = value.checked_shr(bit).unwrap_or(0) & 1;
            self.pending = self.pending.checked_shl(1).unwrap_or(0) | next;
            self.count = self.count.saturating_add(1);
            if self.count == 16 {
                self.flush();
            }
        }
    }

    fn flush(&mut self) {
        if self.count > 0 {
            let filled = self
                .pending
                .checked_shl(16u32.saturating_sub(self.count))
                .unwrap_or(0);
            let word = u16::try_from(filled & 0xffff).unwrap_or(0);
            self.words.extend_from_slice(&word.to_le_bytes());
        }
        self.pending = 0;
        self.count = 0;
    }
}

fn raw_lzx_blocks(contents: &[u8], blocks: usize) -> Built {
    let each = contents.len().div_ceil(blocks);
    let mut stream = Vec::new();
    for (index, run) in contents.chunks(each).enumerate() {
        let mut header = LzxBits::new();
        if index == 0 {
            header.put(0, 1);
        }
        header.put(UNCOMPRESSED_LZX_BLOCK, 3);
        header.put(u32::try_from(run.len())?, 24);
        header.flush();
        stream.extend_from_slice(&header.words);
        for _ in 0..3 {
            stream.extend_from_slice(&1u32.to_le_bytes());
        }
        stream.extend_from_slice(run);
        if !run.len().is_multiple_of(2) {
            stream.push(0);
        }
    }
    Ok(stream)
}

type KeptPartsAndWork = Result<(Vec<Vec<u8>>, u64), Box<dyn std::error::Error>>;

fn kept_parts_and_work(cabinet: Vec<u8>) -> KeptPartsAndWork {
    let held = ProducedBytesHeld::default();
    let work = WorkMeter::unlimited();
    let mut files =
        CABINET_ARCHIVES.open(Object::held(cabinet, work.clone()), &mut context(&held))?;
    let mut parts = Vec::new();
    while let Some(output) = files.next(&mut context(&held))? {
        if let ModuleOutput::Part(part) = output {
            let PartBytes::Decoded { kept: bytes, .. } = part.bytes else {
                return Err("a decoded file is kept".into());
            };
            let mut read = vec![0; usize::try_from(bytes.length())?];
            bytes.read_at(0, &mut read)?;
            parts.push(read);
        }
    }
    Ok((parts, work.spent()))
}

#[test]
fn every_lzx_block_is_charged_its_setup_so_raw_blocks_of_the_same_bytes_cost_more() -> Outcome {
    let _measured_alone = MEASURING_THE_ALLOCATOR
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let contents: Vec<u8> = (0..RAW_BYTES)
        .map(|at| u8::try_from(at.checked_rem(200).unwrap_or(0)).unwrap_or(0))
        .collect();
    let in_blocks = |blocks: usize| -> Built {
        let stream = raw_lzx_blocks(&contents, blocks)?;
        one_folder_cabinet(
            LZX_WINDOW_OF_32_KIB,
            &[Block {
                payload: stream,
                decoded_length: RAW_BYTES,
            }],
            &[Member {
                offset: 0,
                length: u32::try_from(RAW_BYTES)?,
            }],
        )
    };

    let (one_block, one_block_work) = kept_parts_and_work(in_blocks(1)?)?;
    let (many_blocks, many_blocks_work) = kept_parts_and_work(in_blocks(RAW_BLOCKS)?)?;

    assert_eq!(
        one_block,
        std::slice::from_ref(&contents),
        "one raw block decodes to its bytes"
    );
    assert_eq!(
        many_blocks,
        [contents],
        "four raw blocks decode to the same bytes"
    );
    let more_blocks = u64::try_from(RAW_BLOCKS.saturating_sub(1))?;
    let at_least = UNITS_OF_WORK_FOR_AN_LZX_BLOCK_AT_LEAST.saturating_mul(more_blocks);
    assert!(
        many_blocks_work.saturating_sub(one_block_work) >= at_least,
        "{RAW_BLOCKS} raw blocks cost {many_blocks_work} units and one {one_block_work}, \
         less than {at_least} more"
    );
    Ok(())
}

#[test]
fn a_context_given_a_spent_scan_time_admits_nothing() {
    let held = ProducedBytesHeld::default();
    let mut context = context_within(
        &held,
        Room {
            scan_time_spent: true,
            ..UNBOUNDED
        },
    );

    assert_eq!(context.admit(1024), Err(Limit::ScanTime));
}

const LZX_FRAME_BYTES: usize = 32 * 1024;
const LZX_FIRST_FRAME_HEADER_BYTES: usize = 16;

struct SpillFailingOnTheFirstWrite {
    fault_published: Rc<Cell<bool>>,
}

impl ByteStore for SpillFailingOnTheFirstWrite {
    fn produce(&self) -> Result<Box<dyn Production>, StoreError> {
        Ok(Box::new(FaultLatchedOnWrite {
            fault: None,
            fault_published: Rc::clone(&self.fault_published),
        }))
    }

    fn memory_it_can_give_back(&self) -> u64 {
        0
    }

    fn give_back_memory(&self, _bytes: u64) {}
}

struct FaultLatchedOnWrite {
    fault: Option<StoreFault>,
    fault_published: Rc<Cell<bool>>,
}

impl Production for FaultLatchedOnWrite {
    fn write(&mut self, _bytes: &[u8]) -> Result<(), StoreError> {
        self.fault
            .get_or_insert(StoreFault::BoundExceeded { kept_bound: 0 });
        Ok(())
    }

    fn length(&self) -> u64 {
        0
    }

    fn read_back(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        Err(InputError::BeyondTheEnd {
            offset,
            wanted: u64::try_from(into.len()).unwrap_or(u64::MAX),
            length: 0,
        })
    }

    fn kept_whole(&self) -> Result<(), &StoreFault> {
        self.fault.as_ref().map_or(Ok(()), Err)
    }

    fn finished(self: Box<Self>) -> Rc<dyn ObjectBytes> {
        if self.fault.is_some() {
            self.fault_published.set(true);
        }
        let nothing: &'static [u8] = &[];
        Rc::new(nothing)
    }
}

fn lzx_folder_of_two_frames() -> Built {
    let contents = incompressible(LZX_FRAME_BYTES * 2, 5);
    let stream = raw_lzx_blocks(&contents, 2)?;
    let (first, second) = stream.split_at(LZX_FIRST_FRAME_HEADER_BYTES + LZX_FRAME_BYTES);
    one_folder_cabinet(
        LZX_WINDOW_OF_32_KIB,
        &[
            Block {
                payload: first.to_vec(),
                decoded_length: LZX_FRAME_BYTES,
            },
            Block {
                payload: second.to_vec(),
                decoded_length: LZX_FRAME_BYTES,
            },
        ],
        &[Member {
            offset: 0,
            length: u32::try_from(contents.len())?,
        }],
    )
}

#[test]
fn a_store_fault_in_an_lzx_folder_the_solid_blocks_limit_then_refuses_is_published_not_lost()
-> Outcome {
    let _measured_alone = MEASURING_THE_ALLOCATOR
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let cabinet = lzx_folder_of_two_frames()?;
    let fault_published = Rc::new(Cell::new(false));
    let store = SpillFailingOnTheFirstWrite {
        fault_published: Rc::clone(&fault_published),
    };
    let solid_blocks = SolidBlocksKept::within(Some(u64::try_from(LZX_FRAME_BYTES)?));
    let held = ProducedBytesHeld::default();
    let within = |held| {
        context(held)
            .keeping_produced_bytes_in(&store)
            .keeping_solid_blocks_within(&solid_blocks)
    };
    let mut files = CABINET_ARCHIVES.open(
        Object::held(cabinet, WorkMeter::unlimited()),
        &mut within(&held),
    )?;
    let mut reached = Vec::new();
    loop {
        let mut walking = within(&held);
        let output = files.next(&mut walking)?;
        reached.extend(walking.into_refusals());
        if output.is_none() {
            break;
        }
    }

    assert!(
        reached.contains(&Reached::Silently(Limit::LargestSolidBlocks)),
        "the second frame is refused by the solid blocks limit: {reached:?}"
    );
    assert!(
        fault_published.get(),
        "the store's fault on the first frame reaches the scan, not only the limit"
    );
    Ok(())
}

#[test]
fn a_file_decoded_whole_before_a_later_block_of_its_lzx_folder_fails_to_read_is_handed_on_before_the_error()
-> Outcome {
    let _measured_alone = MEASURING_THE_ALLOCATOR
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let contents = incompressible(LZX_FRAME_BYTES * 2, 9);
    let stream = raw_lzx_blocks(&contents, 2)?;
    let (first, second) = stream.split_at(LZX_FIRST_FRAME_HEADER_BYTES + LZX_FRAME_BYTES);
    let first_member = u32::try_from(LZX_FRAME_BYTES)?;
    let cabinet = one_folder_cabinet(
        LZX_WINDOW_OF_32_KIB,
        &[
            Block {
                payload: first.to_vec(),
                decoded_length: LZX_FRAME_BYTES,
            },
            Block {
                payload: second.to_vec(),
                decoded_length: LZX_FRAME_BYTES,
            },
        ],
        &[
            Member {
                offset: 0,
                length: first_member,
            },
            Member {
                offset: first_member,
                length: first_member,
            },
        ],
    )?;
    let second_block_at = cabinet
        .len()
        .saturating_sub(second.len())
        .saturating_sub(BLOCK_HEADER_BYTES);
    let bytes = BlocksUnreadablePast {
        bytes: &cabinet,
        blocks_from: u64::try_from(second_block_at)?,
        readable_up_to: u64::try_from(
            second_block_at
                .saturating_add(BLOCK_HEADER_BYTES)
                .saturating_add(REQUESTS_READ_BEFORE_THE_FAILURE * INPUT_REQUEST_BYTES),
        )?,
    };
    let held = ProducedBytesHeld::default();
    let mut files = CABINET_ARCHIVES.open(
        Object::borrowed(&bytes, WorkMeter::unlimited()),
        &mut context(&held),
    )?;

    let mut handed_on = Vec::new();
    let ended = loop {
        match files.next(&mut context(&held)) {
            Ok(Some(ModuleOutput::Part(part))) => {
                let PartBytes::Decoded { kept, .. } = part.bytes else {
                    return Err("a decoded file is kept".into());
                };
                let mut read = vec![0; usize::try_from(kept.length())?];
                kept.read_at(0, &mut read)?;
                handed_on.push(read);
            }
            Ok(Some(_)) => {}
            Ok(None) => break None,
            Err(error) => break Some(error),
        }
    };

    assert_eq!(
        handed_on,
        [contents
            .get(..LZX_FRAME_BYTES)
            .ok_or("no first frame")?
            .to_vec()],
        "the first file, decoded whole before the failing block, is handed on: {ended:?}"
    );
    assert!(
        matches!(
            ended,
            Some(ModuleError::Input(InputError::Unreadable { .. }))
        ),
        "the input error is handed on for the second file: {ended:?}"
    );
    Ok(())
}

struct SpillFailingPast {
    kept_up_to: u64,
    written: Rc<Cell<u64>>,
    fault_published: Rc<Cell<bool>>,
}

impl ByteStore for SpillFailingPast {
    fn produce(&self) -> Result<Box<dyn Production>, StoreError> {
        Ok(Box::new(FaultLatchedPast {
            kept: Vec::new(),
            kept_up_to: self.kept_up_to,
            written: Rc::clone(&self.written),
            fault: None,
            fault_published: Rc::clone(&self.fault_published),
        }))
    }

    fn memory_it_can_give_back(&self) -> u64 {
        0
    }

    fn give_back_memory(&self, _bytes: u64) {}
}

struct FaultLatchedPast {
    kept: Vec<u8>,
    kept_up_to: u64,
    written: Rc<Cell<u64>>,
    fault: Option<StoreFault>,
    fault_published: Rc<Cell<bool>>,
}

impl Production for FaultLatchedPast {
    fn write(&mut self, bytes: &[u8]) -> Result<(), StoreError> {
        let written = self
            .written
            .get()
            .saturating_add(u64::try_from(bytes.len()).unwrap_or(u64::MAX));
        self.written.set(written);
        if written > self.kept_up_to {
            self.fault
                .get_or_insert(StoreFault::BoundExceeded { kept_bound: 0 });
        } else {
            self.kept.extend_from_slice(bytes);
        }
        Ok(())
    }

    fn length(&self) -> u64 {
        self.kept.as_slice().length()
    }

    fn read_back(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.kept.as_slice().read_at(offset, into)
    }

    fn kept_whole(&self) -> Result<(), &StoreFault> {
        self.fault.as_ref().map_or(Ok(()), Err)
    }

    fn finished(self: Box<Self>) -> Rc<dyn ObjectBytes> {
        if self.fault.is_some() {
            self.fault_published.set(true);
        }
        Rc::new(Kept(self.kept))
    }
}

#[test]
fn a_store_fault_writing_a_later_file_of_an_lzx_folder_comes_after_the_earlier_file_is_handed_on()
-> Outcome {
    let _measured_alone = MEASURING_THE_ALLOCATOR
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let contents = incompressible(LZX_FRAME_BYTES * 2, 13);
    let stream = raw_lzx_blocks(&contents, 2)?;
    let (first, second) = stream.split_at(LZX_FIRST_FRAME_HEADER_BYTES + LZX_FRAME_BYTES);
    let first_member = u32::try_from(LZX_FRAME_BYTES)?;
    let cabinet = one_folder_cabinet(
        LZX_WINDOW_OF_32_KIB,
        &[
            Block {
                payload: first.to_vec(),
                decoded_length: LZX_FRAME_BYTES,
            },
            Block {
                payload: second.to_vec(),
                decoded_length: LZX_FRAME_BYTES,
            },
        ],
        &[
            Member {
                offset: 0,
                length: first_member,
            },
            Member {
                offset: first_member,
                length: first_member,
            },
        ],
    )?;
    let fault_published = Rc::new(Cell::new(false));
    let store = SpillFailingPast {
        kept_up_to: u64::try_from(LZX_FRAME_BYTES)?,
        written: Rc::new(Cell::new(0)),
        fault_published: Rc::clone(&fault_published),
    };
    let held = ProducedBytesHeld::default();
    let within = |held| context(held).keeping_produced_bytes_in(&store);
    let mut files = CABINET_ARCHIVES.open(
        Object::held(cabinet, WorkMeter::unlimited()),
        &mut within(&held),
    )?;

    let mut first_file = None;
    while let Some(output) = files.next(&mut within(&held))? {
        if let ModuleOutput::Part(part) = output {
            let PartBytes::Decoded { kept, .. } = part.bytes else {
                return Err("a decoded file is kept".into());
            };
            let mut read = vec![0; usize::try_from(kept.length())?];
            kept.read_at(0, &mut read)?;
            first_file = Some((read, fault_published.get()));
            break;
        }
    }
    while files.next(&mut within(&held))?.is_some() {}

    assert_eq!(
        first_file,
        Some((
            contents
                .get(..LZX_FRAME_BYTES)
                .ok_or("no first frame")?
                .to_vec(),
            false
        )),
        "the first file is handed on whole before anything after it is written"
    );
    assert!(
        fault_published.get(),
        "the fault writing the later file still reaches the scan"
    );
    Ok(())
}

fn two_files_over_two_lzx_frames(
    seed: u64,
) -> Result<(Vec<u8>, Vec<u8>), Box<dyn std::error::Error>> {
    let contents = incompressible(LZX_FRAME_BYTES * 2, seed);
    let stream = raw_lzx_blocks(&contents, 2)?;
    let (first, second) = stream.split_at(LZX_FIRST_FRAME_HEADER_BYTES + LZX_FRAME_BYTES);
    let first_member = u32::try_from(LZX_FRAME_BYTES)?;
    let cabinet = one_folder_cabinet(
        LZX_WINDOW_OF_32_KIB,
        &[
            Block {
                payload: first.to_vec(),
                decoded_length: LZX_FRAME_BYTES,
            },
            Block {
                payload: second.to_vec(),
                decoded_length: LZX_FRAME_BYTES,
            },
        ],
        &[
            Member {
                offset: 0,
                length: first_member,
            },
            Member {
                offset: first_member,
                length: first_member,
            },
        ],
    )?;
    Ok((cabinet, contents))
}

fn files_read_holding_history(cabinet: Vec<u8>, largest_decoder_history: u64) -> KeptPartsAndWork {
    let held = ProducedBytesHeld::default();
    let work = WorkMeter::unlimited();
    let within = |held| context_holding_history(held, UNBOUNDED, largest_decoder_history);
    let mut files =
        CABINET_ARCHIVES.open(Object::held(cabinet, work.clone()), &mut within(&held))?;
    let mut parts = Vec::new();
    while let Some(output) = files.next(&mut within(&held))? {
        if let ModuleOutput::Part(part) = output {
            let PartBytes::Decoded { kept: bytes, .. } = part.bytes else {
                return Err("a decoded file is kept".into());
            };
            let mut read = vec![0; usize::try_from(bytes.length())?];
            bytes.read_at(0, &mut read)?;
            parts.push(read);
        }
    }
    Ok((parts, work.spent()))
}

#[test]
fn an_lzx_folder_whose_history_cannot_be_held_between_its_files_is_decoded_again_to_where_it_stopped()
-> Outcome {
    let _measured_alone = MEASURING_THE_ALLOCATOR
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let (cabinet, contents) = two_files_over_two_lzx_frames(17)?;
    let expected: Vec<Vec<u8>> = contents
        .chunks(LZX_FRAME_BYTES)
        .map(<[u8]>::to_vec)
        .collect();

    let (held_between, held_work) =
        files_read_holding_history(cabinet.clone(), DEFAULT_DECODER_HISTORY)?;
    let (decoded_again, again_work) = files_read_holding_history(cabinet, 0)?;

    assert_eq!(
        held_between, expected,
        "both files, the history held between them"
    );
    assert_eq!(
        decoded_again, expected,
        "both files, the folder decoded again for the second"
    );
    let first_frame_charged = u64::try_from(LZX_FRAME_BYTES / BYTES_DECODED_FOR_A_UNIT)?;
    assert!(
        again_work.saturating_sub(held_work) >= first_frame_charged,
        "decoding the first frame again is charged: {again_work} units against {held_work}"
    );
    Ok(())
}

const LONG_ENTRY_FRAMES: usize = 32;
const MSZIP_FINAL_STORED_BLOCK: u8 = 1;
const LZX_WINDOW_15_BITS: u32 = 15;

fn walk_of(cabinet: &[u8]) -> impl Fn(&WorkMeter) -> Walk {
    move |work| {
        let held = ProducedBytesHeld::default();
        let mut parts = 0usize;
        let ended = (|| {
            let mut files = CABINET_ARCHIVES.open(
                Object::held(cabinet.to_vec(), work.clone()),
                &mut context(&held),
            )?;
            while let Some(output) = files.next(&mut context(&held))? {
                if matches!(output, ModuleOutput::Part(_)) {
                    parts = parts.saturating_add(1);
                }
            }
            Ok(())
        })();
        Walk { parts, ended }
    }
}

fn varied_letters(length: usize, seed: u64) -> Vec<u8> {
    incompressible(length, seed)
        .into_iter()
        .map(|byte| b'0' + (byte & 0x3f))
        .collect()
}

fn mszip_block(frame: &[u8]) -> Result<Block, Box<dyn std::error::Error>> {
    Ok(Block {
        payload: [MSZIP_MARK, mszip_deflated(frame)?.as_slice()].concat(),
        decoded_length: frame.len(),
    })
}

fn lzx_blocks(contents: &[u8]) -> Result<Vec<Block>, Box<dyn std::error::Error>> {
    let settings = LzxSettings {
        window_bits: LZX_WINDOW_15_BITS,
        blocks: LzxBlocks::Verbatim,
        translation_size: None,
    };
    let frames = lzx_frames(contents, settings).ok_or("the contents are coded")?;
    Ok(frames
        .into_iter()
        .zip(contents.chunks(BLOCK_DATA_BYTES))
        .map(|(payload, frame)| Block {
            payload,
            decoded_length: frame.len(),
        })
        .collect())
}

fn one_member_cabinet(compression: u16, blocks: &[Block], length: usize) -> Built {
    one_folder_cabinet(
        compression,
        blocks,
        &[Member {
            offset: 0,
            length: u32::try_from(length)?,
        }],
    )
}

#[test]
fn one_long_mszip_or_lzx_entry_stops_inside_the_entry_when_the_work_budget_runs_out() -> Outcome {
    let _measured_alone = MEASURING_THE_ALLOCATOR
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let length = LONG_ENTRY_FRAMES * BLOCK_DATA_BYTES;
    for (name, contents) in [
        ("literals", varied_letters(length, 5)),
        ("long matches", vec![b'x'; length]),
    ] {
        let mszip = contents
            .chunks(BLOCK_DATA_BYTES)
            .map(mszip_block)
            .collect::<Result<Vec<_>, _>>()?;
        for (codec, compression, blocks) in [
            ("MSZIP", MSZIP, mszip),
            ("LZX", LZX_WINDOW_15, lzx_blocks(&contents)?),
        ] {
            let cabinet = one_member_cabinet(compression, &blocks, length)?;
            assert_the_work_budget_stops_inside_the_entry(
                &format!("{codec} {name}"),
                walk_of(&cabinet),
            );
        }
    }
    Ok(())
}

fn work_walking(cabinet: Vec<u8>) -> Result<u64, ModuleError> {
    let work = WorkMeter::unlimited();
    walked(cabinet, work.clone(), UNBOUNDED)?;
    Ok(work.spent())
}

fn price_of(work: DecodingWork, times: usize) -> u64 {
    let meter = WorkMeter::unlimited();
    for _ in 0..times {
        meter.charge_decoding(work);
    }
    meter.spent()
}

const MORE_FILES: usize = 200;

#[test]
fn each_cabinet_file_is_charged() -> Outcome {
    let _measured_alone = MEASURING_THE_ALLOCATOR
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let listing = |files: usize| {
        let members = (0..files)
            .map(|_| Member {
                offset: 0,
                length: 0,
            })
            .collect::<Vec<_>>();
        one_folder_cabinet(STORED, &stored_blocks(1), &members)
    };

    let added = work_walking(listing(1 + MORE_FILES)?)? - work_walking(listing(1)?)?;

    let price = price_of(DecodingWork::CabinetFile, MORE_FILES);
    assert!(added >= price, "{added} units for files priced at {price}");
    Ok(())
}

fn one_byte_stored_in_a_block(compression: u16) -> Result<Block, Box<dyn std::error::Error>> {
    let payload = if compression == MSZIP {
        [
            MSZIP_MARK,
            &[MSZIP_FINAL_STORED_BLOCK],
            &1u16.to_le_bytes(),
            &(!1u16).to_le_bytes(),
            b"x",
        ]
        .concat()
    } else {
        lzx_uncompressed_frame(b"x")?
    };
    Ok(Block {
        payload,
        decoded_length: 1,
    })
}

#[test]
fn opening_an_mszip_or_lzx_folder_is_charged() -> Outcome {
    let _measured_alone = MEASURING_THE_ALLOCATOR
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    for (name, compression, opening) in [
        ("MSZIP", MSZIP, DecodingWork::MszipFolderOpened),
        ("LZX", LZX_WINDOW_15, DecodingWork::LzxFolderOpened),
    ] {
        let extracting = |length: usize| {
            let block = one_byte_stored_in_a_block(compression)?;
            one_member_cabinet(compression, &[block], length)
        };

        let added = work_walking(extracting(1)?)? - work_walking(extracting(0)?)?;

        let price = price_of(opening, 1);
        assert!(
            added >= price,
            "{name}: {added} units to open a folder priced at {price}"
        );
    }
    Ok(())
}

#[test]
fn an_mszip_folder_opened_again_for_an_earlier_file_is_charged_again() -> Outcome {
    let _measured_alone = MEASURING_THE_ALLOCATOR
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let listing = |offsets: [u32; 2]| {
        let blocks = [
            one_byte_stored_in_a_block(MSZIP)?,
            one_byte_stored_in_a_block(MSZIP)?,
        ];
        let members = offsets.map(|offset| Member { offset, length: 1 });
        one_folder_cabinet(MSZIP, &blocks, &members)
    };

    let added = work_walking(listing([1, 0])?)? - work_walking(listing([0, 1])?)?;

    let price = price_of(DecodingWork::MszipFolderOpened, 1);
    assert!(
        added >= price,
        "{added} units to open it again, priced at {price}"
    );
    Ok(())
}

fn work_walking_holding_history(
    cabinet: Vec<u8>,
    largest_decoder_history: u64,
) -> Result<u64, ModuleError> {
    let held = ProducedBytesHeld::default();
    let work = WorkMeter::unlimited();
    let holding = || context_holding_history(&held, UNBOUNDED, largest_decoder_history);
    let mut files = CABINET_ARCHIVES.open(Object::held(cabinet, work.clone()), &mut holding())?;
    let mut parts = 0usize;
    while let Some(output) = files.next(&mut holding())? {
        if matches!(output, ModuleOutput::Part(_)) {
            parts = parts.saturating_add(1);
        }
    }
    assert_eq!(parts, 2, "both files are extracted");
    Ok(work.spent())
}

#[test]
fn an_lzx_folder_whose_decoder_could_not_be_set_aside_is_charged_for_opening_it_again() -> Outcome {
    let _measured_alone = MEASURING_THE_ALLOCATOR
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let raw = incompressible(2 * BLOCK_DATA_BYTES, 13);
    let mut first = lzx_uncompressed_frame(&raw)?;
    let second = first.split_off(first.len().saturating_sub(BLOCK_DATA_BYTES));
    let blocks = [first, second].map(|payload| Block {
        payload,
        decoded_length: BLOCK_DATA_BYTES,
    });
    let members = [0, u32::try_from(BLOCK_DATA_BYTES)?].map(|offset| Member { offset, length: 1 });
    let cabinet = one_folder_cabinet(LZX_WINDOW_15, &blocks, &members)?;

    let set_aside = work_walking_holding_history(cabinet.clone(), DEFAULT_DECODER_HISTORY)?;
    let opened_again = work_walking_holding_history(cabinet, 0)?;

    let first_frame_decoded_again = DecodingWork::Decoded {
        by: Codec::Lzx,
        decoded: Decoded {
            bytes_taken: u64::try_from(BLOCK_DATA_BYTES)?,
            bytes_made: 2 * u64::try_from(BLOCK_DATA_BYTES)?,
            ..Decoded::default()
        },
    };
    let price = price_of(first_frame_decoded_again, 1) + price_of(DecodingWork::LzxFolderOpened, 1);
    let added = opened_again - set_aside;
    assert!(
        added >= price,
        "{added} units to open it again, priced at {price}"
    );
    Ok(())
}

fn extracted(cabinet: Vec<u8>) -> Result<(Vec<Vec<u8>>, Vec<Reached>), ModuleError> {
    let held = ProducedBytesHeld::default();
    let object = Object::held(cabinet, WorkMeter::unlimited());
    let mut opening = context(&held);
    let mut files = CABINET_ARCHIVES.open(object.clone(), &mut opening)?;
    let mut reached = opening.into_refusals();
    let mut parts = Vec::new();
    loop {
        let mut walking = context(&held);
        let output = files.next(&mut walking)?;
        reached.extend(walking.into_refusals());
        match output {
            Some(ModuleOutput::Part(part)) => {
                let bytes = match part.bytes {
                    PartBytes::Kept(kept) | PartBytes::Decoded { kept, .. } => {
                        let mut all = vec![0u8; usize::try_from(kept.length()).unwrap_or(0)];
                        kept.read_at(0, &mut all)?;
                        all
                    }
                    PartBytes::Produced(produced) => produced,
                    _ => Vec::new(),
                };
                parts.push(bytes);
            }
            Some(_) => {}
            None => return Ok((parts, reached)),
        }
    }
}

#[test]
fn an_lzx_match_reaching_before_the_first_byte_made_is_not_accepted() -> Outcome {
    let _measured_alone = MEASURING_THE_ALLOCATOR
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let raw = varied_letters(100, 17);
    let copying_from = |offset: u32| {
        let payload = lzx_copying_from_a_loaded_offset(LZX_WINDOW_15_BITS, &raw, offset, 8)
            .ok_or("the match is coded")?;
        let length = raw.len() + 8;
        let block = Block {
            payload,
            decoded_length: length,
        };
        one_member_cabinet(LZX_WINDOW_15, &[block], length)
    };

    let (from_the_first_byte, _) = extracted(copying_from(100)?)?;
    let (from_before_it, reached) = extracted(copying_from(101)?)?;

    assert_eq!(from_the_first_byte, [[raw.as_slice(), &raw[..8]].concat()]);
    assert_eq!(from_before_it, Vec::<Vec<u8>>::new());
    assert!(
        reached.contains(&Reached::Silently(Limit::DamagedStructure)),
        "{reached:?}"
    );
    Ok(())
}

#[derive(Default)]
struct DeflateBits {
    bytes: Vec<u8>,
    used: usize,
}

impl DeflateBits {
    fn bit(&mut self, bit: u32) {
        if self.used.is_multiple_of(8) {
            self.bytes.push(0);
        }
        if let Some(last) = self.bytes.last_mut()
            && bit & 1 == 1
        {
            *last |= 1 << (self.used % 8);
        }
        self.used += 1;
    }

    fn fixed_code(&mut self, code: u32, length: u32) {
        for at in (0..length).rev() {
            self.bit(code >> at);
        }
    }

    fn fixed_literal(&mut self, byte: u8) {
        self.fixed_code(0x30 + u32::from(byte), 8);
    }
}

#[test]
fn an_mszip_match_is_cut_where_the_32_kib_frame_ends() -> Outcome {
    let _measured_alone = MEASURING_THE_ALLOCATOR
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let stored = varied_letters(BLOCK_DATA_BYTES - 2, 19);
    let length = u16::try_from(stored.len())?;
    let mut last_block = DeflateBits::default();
    last_block.bit(1);
    last_block.bit(1);
    last_block.bit(0);
    let length_10 = 264 - 256;
    last_block.fixed_code(length_10, 7);
    let distance_1 = 0;
    last_block.fixed_code(distance_1, 5);
    for byte in *b"XYZ" {
        last_block.fixed_literal(byte);
    }
    let end_of_block = 0;
    last_block.fixed_code(end_of_block, 7);
    let payload = [
        MSZIP_MARK,
        &[0],
        &length.to_le_bytes(),
        &(!length).to_le_bytes(),
        &stored,
        &last_block.bytes,
    ]
    .concat();
    let block = Block {
        payload,
        decoded_length: BLOCK_DATA_BYTES,
    };
    let repeated = *stored.last().ok_or("bytes are stored")?;
    let mut expected = stored.clone();
    expected.extend([repeated; 2]);
    expected[..8].fill(repeated);
    expected[8..11].copy_from_slice(b"XYZ");

    let (parts, _) = extracted(one_member_cabinet(MSZIP, &[block], BLOCK_DATA_BYTES)?)?;

    assert!(
        parts == [expected],
        "the frame holds what was written past its end at its start"
    );
    Ok(())
}

fn stored_deflate_block(last: bool, declared: &[u8]) -> Built {
    let length = u16::try_from(declared.len())?;
    Ok([
        &[u8::from(last)],
        length.to_le_bytes().as_slice(),
        &(!length).to_le_bytes(),
        declared,
    ]
    .concat())
}

fn whole_mszip_block(contents: &[u8]) -> Built {
    Ok([MSZIP_MARK, &stored_deflate_block(true, contents)?].concat())
}

fn filled_to_a_frame(decoded: &[u8]) -> Vec<u8> {
    let mut frame = decoded.to_vec();
    frame.resize(BLOCK_DATA_BYTES, 0);
    frame
}

fn mszip_file_of(packed: Vec<u8>) -> Built {
    let _measured_alone = MEASURING_THE_ALLOCATOR
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let block = Block {
        payload: packed,
        decoded_length: BLOCK_DATA_BYTES,
    };
    let declared = LONGEST_FILE_READ_FROM_ONE_BLOCK;
    let (parts, reached) = extracted(one_member_cabinet(MSZIP, &[block], declared)?)?;
    assert!(
        reached.contains(&Reached::Silently(Limit::DamagedStructure)),
        "{reached:?}"
    );
    Ok(parts.concat())
}

#[test]
fn the_mszip_blocks_a_failed_one_was_decoded_over_are_decoded_after_it() -> Outcome {
    let second = whole_mszip_block(b"the second block")?;
    let third = whole_mszip_block(b"the third block")?;
    let failed = [
        MSZIP_MARK,
        &stored_deflate_block(false, &second)?,
        &[MALFORMED_FINAL_DEFLATE_BLOCK],
    ]
    .concat();

    let file = mszip_file_of([failed, third].concat())?;

    let expected = [
        filled_to_a_frame(&second),
        b"the second block".to_vec(),
        b"the third block".to_vec(),
    ]
    .concat();
    assert!(
        file == expected,
        "the block decoded over is decoded, {} bytes in all",
        file.len()
    );
    Ok(())
}

#[test]
fn after_a_failed_mszip_block_the_next_is_looked_for_from_the_run_of_input_it_failed_in() -> Outcome
{
    let in_the_first_run = whole_mszip_block(b"in the run the failed block began in")?;
    let in_the_second_run = whole_mszip_block(b"in the run it failed in")?;
    let mut decoded_over = in_the_first_run;
    decoded_over.resize(
        FOLDER_INPUT_RUN_BYTES - MSZIP_MARK.len() - STORED_BLOCK_HEADER_BYTES,
        b'.',
    );
    decoded_over.extend_from_slice(&in_the_second_run);
    let after = whole_mszip_block(b"after it")?;
    let failed = [
        MSZIP_MARK,
        &stored_deflate_block(false, &decoded_over)?,
        &[MALFORMED_FINAL_DEFLATE_BLOCK],
    ]
    .concat();

    let file = mszip_file_of([failed, after].concat())?;

    let expected = [
        filled_to_a_frame(&decoded_over),
        b"in the run it failed in".to_vec(),
        b"after it".to_vec(),
    ]
    .concat();
    assert!(
        file == expected,
        "the block of the earlier run is not decoded, {} bytes in all",
        file.len()
    );
    Ok(())
}

fn numbered(bits: &mut DeflateBits, value: u32, length: u32) {
    for at in 0..length {
        bits.bit(value >> at);
    }
}

const CODED_A: u32 = 0;
const CODED_END_OF_BLOCK: u32 = 1;

fn block_coding_a_with_unused_codes_of(literal: u32, distance: u32) -> DeflateBits {
    const LENGTHS_IN_ORDER: [u32; 18] =
        [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1];
    const RUN_OF_ZEROS: u32 = 18;
    const SHORTEST_RUN_OF_ZEROS: u32 = 11;
    const RUNS_OF_ZEROS_THAT_READ_AS_THE_MARK: [u32; 2] = [44, 29];
    let mut lengths_coded = [1, distance, literal, RUN_OF_ZEROS];
    lengths_coded.sort_unstable();
    let mut bits = DeflateBits::default();
    let last_block = 0;
    let dynamic_block = 2;
    let distances = 3;
    numbered(&mut bits, last_block, 1);
    numbered(&mut bits, dynamic_block, 2);
    numbered(&mut bits, 0, 5);
    numbered(&mut bits, distances - 1, 5);
    numbered(&mut bits, 18 - 4, 4);
    for length in LENGTHS_IN_ORDER {
        numbered(&mut bits, 2 * u32::from(lengths_coded.contains(&length)), 3);
    }
    let coded = |bits: &mut DeflateBits, length: u32| {
        let code = lengths_coded.iter().position(|coded| *coded == length);
        bits.fixed_code(u32::try_from(code.unwrap_or(0)).unwrap_or(0), 2);
    };
    let zeros = |bits: &mut DeflateBits, count: u32| {
        coded(bits, RUN_OF_ZEROS);
        numbered(bits, count - SHORTEST_RUN_OF_ZEROS, 7);
    };
    zeros(&mut bits, u32::from(b'A'));
    coded(&mut bits, 1);
    coded(&mut bits, literal);
    let mut zeros_left = 256 - u32::from(b'C');
    while bits.used % 8 != 7 {
        zeros(&mut bits, SHORTEST_RUN_OF_ZEROS);
        zeros_left -= SHORTEST_RUN_OF_ZEROS;
    }
    let mark_at = bits.bytes.len();
    for count in RUNS_OF_ZEROS_THAT_READ_AS_THE_MARK {
        zeros(&mut bits, count);
        zeros_left -= count;
    }
    zeros(&mut bits, zeros_left);
    assert_eq!(bits.bytes.get(mark_at..mark_at + 2), Some(MSZIP_MARK));
    for length in [1, 1, 1, distance] {
        coded(&mut bits, length);
    }
    bits
}

#[test]
fn an_mszip_block_is_read_by_its_short_codes_when_they_leave_none_unused_beside_longer_ones()
-> Outcome {
    let _measured_alone = MEASURING_THE_ALLOCATOR
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    for (literal, distance, read) in [(10, 7, true), (9, 7, false), (10, 6, false)] {
        let mut bits = block_coding_a_with_unused_codes_of(literal, distance);
        for code in [CODED_A, CODED_A, CODED_A, CODED_END_OF_BLOCK] {
            bits.bit(code);
        }
        let empty_last_block = 0b011;
        numbered(&mut bits, empty_last_block, 3);
        bits.fixed_code(0, 7);
        let block = Block {
            payload: [MSZIP_MARK, &bits.bytes].concat(),
            decoded_length: 3,
        };

        let (parts, reached) = extracted(one_member_cabinet(MSZIP, &[block], 3)?)?;

        let expected = if read { b"AAA" } else { &[0; 3] };
        assert_eq!(parts, [expected], "codes of {literal} and {distance} bits");
        assert_eq!(
            reached.is_empty(),
            read,
            "codes of {literal} and {distance} bits: {reached:?}"
        );
    }
    Ok(())
}

#[test]
fn after_a_failed_mszip_block_the_next_is_looked_for_past_the_last_code_lengths_read() -> Outcome {
    let before_the_lengths = whole_mszip_block(b"before the code lengths")?;
    let after = whole_mszip_block(b"after them")?;
    let mut code_lengths = block_coding_a_with_unused_codes_of(10, 7);
    code_lengths.bit(CODED_END_OF_BLOCK);
    numbered(
        &mut code_lengths,
        u32::from(MALFORMED_FINAL_DEFLATE_BLOCK),
        3,
    );
    let failed = [
        MSZIP_MARK,
        &stored_deflate_block(false, &before_the_lengths)?,
        &code_lengths.bytes,
    ]
    .concat();

    let file = mszip_file_of([failed, after].concat())?;

    let expected = [
        filled_to_a_frame(&before_the_lengths),
        b"after them".to_vec(),
    ]
    .concat();
    assert!(
        file == expected,
        "the block before the code lengths is not decoded, {} bytes in all",
        file.len()
    );
    Ok(())
}

#[test]
fn after_an_mszip_block_failed_in_its_code_lengths_the_next_is_looked_for_past_what_came_before_them()
-> Outcome {
    let before_the_lengths = whole_mszip_block(b"before the code lengths")?;
    let after = whole_mszip_block(b"after them")?;
    let every_length_of_one_bit = {
        let mut bits = DeflateBits::default();
        let dynamic_block = 0b100;
        numbered(&mut bits, dynamic_block, 3);
        numbered(&mut bits, 0, 5 + 5);
        numbered(&mut bits, 19 - 4, 4);
        for _ in 0..19 {
            numbered(&mut bits, 1, 3);
        }
        bits.bytes
    };
    let failed = [
        MSZIP_MARK,
        &stored_deflate_block(false, &before_the_lengths)?,
        &every_length_of_one_bit,
    ]
    .concat();

    let file = mszip_file_of([failed, after].concat())?;

    let expected = [
        filled_to_a_frame(&before_the_lengths),
        b"after them".to_vec(),
    ]
    .concat();
    assert!(
        file == expected,
        "the block before the code lengths is not decoded, {} bytes in all",
        file.len()
    );
    Ok(())
}

fn runs_of_blocks_each_decoded_to_the_end_of_its_run(runs: usize) -> (Vec<u8>, usize) {
    let marked_header_bytes = MSZIP_MARK.len() + STORED_BLOCK_HEADER_BYTES;
    let ends_at = FOLDER_INPUT_RUN_BYTES - 1;
    let mut run = Vec::new();
    while let Some(left) = ends_at.checked_sub(run.len() + marked_header_bytes) {
        let length = u16::try_from(left).unwrap_or(0);
        run.extend_from_slice(MSZIP_MARK);
        run.push(0);
        run.extend_from_slice(&length.to_le_bytes());
        run.extend_from_slice(&(!length).to_le_bytes());
    }
    let blocks = runs * (run.len() / marked_header_bytes);
    run.resize(FOLDER_INPUT_RUN_BYTES, MALFORMED_FINAL_DEFLATE_BLOCK);
    (run.repeat(runs), blocks)
}

#[test]
fn every_byte_decoded_again_after_a_failed_mszip_block_is_charged_and_the_work_grows_with_the_input()
-> Outcome {
    let _measured_alone = MEASURING_THE_ALLOCATOR
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let work_over = |runs: usize| -> Result<u64, Box<dyn std::error::Error>> {
        let (payload, blocks) = runs_of_blocks_each_decoded_to_the_end_of_its_run(runs);
        let decoded_again = payload.len() / 2 * blocks / runs;
        let block = Block {
            payload,
            decoded_length: BLOCK_DATA_BYTES,
        };
        let spent = work_walking(one_member_cabinet(
            MSZIP,
            &[block],
            blocks * BLOCK_DATA_BYTES,
        )?)?;
        let price = price_of(
            DecodingWork::Decoded {
                by: Codec::Mszip,
                decoded: Decoded {
                    bytes_taken: u64::try_from(decoded_again)?,
                    bytes_made: u64::try_from(blocks * BLOCK_DATA_BYTES)?,
                    ..Decoded::default()
                },
            },
            1,
        );
        assert!(spent >= price, "{spent} units over {runs} runs, at {price}");
        Ok(spent)
    };

    let one = work_over(4)?;
    let twice = work_over(8)?;

    assert!(
        twice <= 2 * one,
        "{twice} units over twice the input that took {one}"
    );
    Ok(())
}

use std::alloc::System;
use std::cell::Cell;
use std::hash::{DefaultHasher, Hash as _, Hasher as _};
use std::rc::Rc;
use std::sync::{Mutex, MutexGuard, PoisonError};

use cap::Cap;
use debar_formats::{
    Accounts, BoundedMemory, ByteStore, ContentBeingScanned, ContextOfTheObject,
    DEFAULT_DEEPEST_RTF_OBJECT_DATA, DecoderHistoryHeld, FormatModule, Limit, ModuleContext,
    ModuleOutput, Object, ObjectWindow, OpenedAs, PartBytes, PartOutcome, ProducedBytesHeld,
    Production, Reached, ReadFrom, Regenerable, Room, Settlement, StoreError, StoreFault,
    WorkBeyondTheReference,
};
use debar_image::ObjectKind;
use debar_matching::WorkMeter;
use debar_platform::input::{InputError, ObjectBytes};

#[global_allocator]
pub static ALLOCATOR: Cap<System> = Cap::new(System, usize::MAX);
static MEASURED_ALONE: Mutex<()> = Mutex::new(());

pub const HELD_OUTSIDE_EVERY_BOUND: usize = 4096;
const WALKS_THE_TEST_RUNNER_CANNOT_ALL_DISTURB: usize = 8;
const MOST_PARTS: usize = 50_000;
const MOST_LIMITS: usize = 64;

struct KeepingStore(Rc<Cell<usize>>);

struct Kept {
    bytes: Vec<u8>,
    held: Rc<Cell<usize>>,
}

const HELD_FOR_A_UNIT: usize = size_of::<Kept>() + 2 * size_of::<usize>();

impl ByteStore for KeepingStore {
    fn produce(&self) -> Result<Box<dyn Production>, StoreError> {
        Ok(Box::new(Kept {
            bytes: Vec::new(),
            held: self.0.clone(),
        }))
    }

    fn memory_it_can_give_back(&self) -> u64 {
        0
    }

    fn give_back_memory(&self, _bytes: u64) {}
}

impl Production for Kept {
    fn write(&mut self, bytes: &[u8]) -> Result<(), StoreError> {
        self.bytes.extend_from_slice(bytes);
        Ok(())
    }

    fn length(&self) -> u64 {
        self.bytes.as_slice().length()
    }

    fn read_back(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.bytes.as_slice().read_at(offset, into)
    }

    fn kept_whole(&self) -> Result<(), &StoreFault> {
        Ok(())
    }

    fn finished(self: Box<Self>) -> Rc<dyn ObjectBytes> {
        let bytes = self.bytes.into_boxed_slice().into_vec();
        self.held
            .set(self.held.get() + bytes.capacity() + HELD_FOR_A_UNIT);
        Rc::new(KeptUnit {
            bytes,
            held: self.held,
        })
    }
}

struct KeptUnit {
    bytes: Vec<u8>,
    held: Rc<Cell<usize>>,
}

impl Drop for KeptUnit {
    fn drop(&mut self) {
        self.held
            .set(self.held.get() - self.bytes.capacity() - HELD_FOR_A_UNIT);
    }
}

impl ObjectBytes for KeptUnit {
    fn length(&self) -> u64 {
        self.bytes.as_slice().length()
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.bytes.as_slice().read_at(offset, into)
    }
}

struct Beyond(WorkMeter);

impl WorkBeyondTheReference for Beyond {
    fn meter(&self) -> WorkMeter {
        self.0.clone()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct PartSeen {
    pub length: usize,
    digest: u64,
}

impl PartSeen {
    pub fn of(bytes: &[u8]) -> Self {
        let mut hasher = DefaultHasher::new();
        bytes.hash(&mut hasher);
        Self {
            length: bytes.len(),
            digest: hasher.finish(),
        }
    }
}

pub type Module = (&'static dyn FormatModule, ObjectKind, Option<u64>);

pub struct Walked {
    pub most_uncharged: usize,
    pub most_charged_to_the_reading: u64,
    pub most_charged_to_the_extra: u64,
    pub parts: Vec<PartSeen>,
    pub limits: Vec<Limit>,
    pub most_state_beyond_what_was_stated: usize,
    pub times_the_module_went_back: u64,
}

impl Walked {
    fn nothing_yet() -> Self {
        Self {
            most_uncharged: 0,
            most_charged_to_the_reading: 0,
            most_charged_to_the_extra: 0,
            parts: Vec::with_capacity(MOST_PARTS),
            limits: Vec::with_capacity(MOST_LIMITS),
            most_state_beyond_what_was_stated: 0,
            times_the_module_went_back: 0,
        }
    }

    fn named(&mut self, refusals: Vec<Reached>) {
        for refusal in refusals {
            let limit = match refusal {
                Reached::Alerting(limit)
                | Reached::InTheLinesAt { limit, .. }
                | Reached::Silently(limit)
                | Reached::CuttingShort(limit)
                | Reached::BeyondTheReference(limit)
                | Reached::ByTheReferenceAlone(limit)
                | Reached::DecliningTrust(limit) => limit,
            };
            if !self.limits.contains(&limit) {
                self.limits.push(limit);
            }
        }
    }

    pub fn holds_only_what_it_charges(&self, name: &str) {
        self.holds_uncharged_at_most(HELD_OUTSIDE_EVERY_BOUND, name);
    }

    pub fn holds_uncharged_at_most(&self, bytes: usize, name: &str) {
        assert!(
            self.most_uncharged <= bytes,
            "{name}: {} bytes held between two parts are in no bound",
            self.most_uncharged,
        );
        assert_eq!(self.most_state_beyond_what_was_stated, 0, "{name}");
    }

    pub fn holds(&self, contents: &[u8]) -> bool {
        self.parts.contains(&PartSeen::of(contents))
    }
}

pub fn measured_alone() -> MutexGuard<'static, ()> {
    MEASURED_ALONE
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
}

fn opened_alone(kind: ObjectKind) -> ContextOfTheObject {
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
        largest_decoder_history: 1 << 30,
        found_inside_another: false,
        facts_wanted: false,
        records_wanted: false,
        current_kind: kind,
        text_normalised_in_pieces_of: None,
    }
}

fn state_beyond_what_is_stated(part: &dyn Regenerable, spare: impl Fn() -> u64) -> usize {
    let (unread, spare_unread) = (ALLOCATOR.allocated(), spare());
    let half = part.length() / 2;
    let mut some = [0u8; 16];
    let wanted = usize::try_from(part.length() - half)
        .unwrap()
        .min(some.len());
    part.read_at(half, &mut some[..wanted]).unwrap();
    let state = ALLOCATOR.allocated().saturating_sub(unread);
    let bounded = part.most_reading_state_bytes() + spare().saturating_sub(spare_unread);
    state.saturating_sub(usize::try_from(bounded).unwrap())
}

fn held_by_the_walk_alone(walk: impl Fn() -> Walked) -> Walked {
    let uncharged = |walked: &Walked| {
        (
            walked.most_uncharged,
            walked.most_state_beyond_what_was_stated,
        )
    };
    let mut walked = walk();
    for _ in 1..WALKS_THE_TEST_RUNNER_CANNOT_ALL_DISTURB {
        if walked.most_uncharged <= HELD_OUTSIDE_EVERY_BOUND
            && walked.most_state_beyond_what_was_stated == 0
        {
            break;
        }
        let before = uncharged(&walked);
        walked = walk();
        if uncharged(&walked) == before {
            break;
        }
    }
    walked
}

pub fn walked_within(module: Module, file: Vec<u8>, most: Option<u64>) -> Walked {
    let file = file.into_boxed_slice();
    held_by_the_walk_alone(|| {
        walked(
            module,
            &file,
            Object::held,
            &Cell::new(0),
            [most; 2],
            None,
            Opened {
                as_a: OpenedAs::TheKindItIsTypedAs,
                being_scanned: ContentBeingScanned::Required,
            },
        )
    })
}

pub fn walked_as_its_beginning_shows_within(
    module: Module,
    file: Vec<u8>,
    most: Option<u64>,
) -> Walked {
    let file = file.into_boxed_slice();
    held_by_the_walk_alone(|| {
        walked(
            module,
            &file,
            Object::held,
            &Cell::new(0),
            [most; 2],
            None,
            Opened {
                as_a: OpenedAs::AKindItsBeginningShows,
                being_scanned: ContentBeingScanned::Required,
            },
        )
    })
}

#[derive(Clone, Copy)]
struct Opened {
    as_a: OpenedAs,
    being_scanned: ContentBeingScanned,
}

struct ReadsCounted {
    bytes: Vec<u8>,
    stands_at: Cell<u64>,
    times_gone_back: Rc<Cell<u64>>,
}

impl ObjectBytes for ReadsCounted {
    fn length(&self) -> u64 {
        self.bytes.as_slice().length()
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        if offset < self.stands_at.get() {
            self.times_gone_back.set(self.times_gone_back.get() + 1);
        }
        self.stands_at.set(offset + into.as_ref().length());
        self.bytes.as_slice().read_at(offset, into)
    }
}

pub fn walked_counting_the_times_it_goes_back(module: Module, file: Vec<u8>) -> Walked {
    let file = file.into_boxed_slice();
    let times_gone_back = Rc::new(Cell::new(0));
    let counted = ReadsCounted {
        bytes: file.to_vec(),
        stands_at: Cell::new(0),
        times_gone_back: times_gone_back.clone(),
    };
    walked(
        module,
        &file,
        |_, work| Object::kept(Rc::new(counted), work),
        &times_gone_back,
        [None; 2],
        None,
        Opened {
            as_a: OpenedAs::TheKindItIsTypedAs,
            being_scanned: ContentBeingScanned::Required,
        },
    )
}

pub fn walked_with_its_accounts_within(
    module: Module,
    file: Vec<u8>,
    most: Option<u64>,
    being_scanned: ContentBeingScanned,
) -> Walked {
    walked_with_its_accounts_within_each(module, file, [most; 2], being_scanned)
}

pub fn walked_with_its_accounts_within_each(
    module: Module,
    file: Vec<u8>,
    most: [Option<u64>; 2],
    being_scanned: ContentBeingScanned,
) -> Walked {
    let file = file.into_boxed_slice();
    held_by_the_walk_alone(|| {
        let accounts = Accounts::kept_apart(BoundedMemory::default(), WorkMeter::unlimited());
        walked(
            module,
            &file,
            Object::held,
            &Cell::new(0),
            most,
            Some(&accounts),
            Opened {
                as_a: OpenedAs::TheKindItIsTypedAs,
                being_scanned,
            },
        )
    })
}

fn walked(
    (module, kind, mark): Module,
    file: &[u8],
    as_an_object: impl FnOnce(Vec<u8>, WorkMeter) -> Object<'static>,
    times_gone_back: &Cell<u64>,
    [most_reading, most_extra]: [Option<u64>; 2],
    accounts: Option<&Accounts>,
    opened: Opened,
) -> Walked {
    let work = WorkMeter::unlimited();
    let beyond = Beyond(WorkMeter::unlimited());
    let kept = Rc::new(Cell::new(0));
    let store = KeepingStore(kept.clone());
    let decoders = DecoderHistoryHeld::default();
    let reading = BoundedMemory::bounded_by(most_reading);
    let extra = BoundedMemory::bounded_by(most_extra);
    let held = ProducedBytesHeld::default();
    let context = |last_part: Option<PartOutcome>| {
        let mut context = ModuleContext::new(
            opened_alone(kind),
            last_part,
            work.clone(),
            &held,
            &decoders,
            &reading,
        )
        .keeping_produced_bytes_in(&store)
        .keeping_bytes_beyond_the_reference_in(&store)
        .reading_beyond_the_reference_within(extra.clone())
        .metering_work_beyond_the_reference_by(&beyond)
        .keeping_accounts(accounts.cloned())
        .scanning(opened.being_scanned);
        if opened.as_a == OpenedAs::AKindItsBeginningShows {
            context.opens_it_as_its_beginning_shows();
        }
        context
    };
    let mut object = as_an_object(file.to_vec(), work.clone());
    object.note_the_mark_it_was_recognised_by(mark);
    let mut walked = Walked::nothing_yet();
    let accounted_for = || accounts.map_or(0, |accounts| accounts.memory().held());
    let before = ALLOCATOR.allocated();
    let mut opening = context(None);
    let mut source = module.open(object, &mut opening).unwrap();
    walked.named(opening.into_refusals());
    loop {
        let last_part = (!walked.parts.is_empty()).then_some(PartOutcome::Scanned);
        let mut asked = context(last_part);
        let went_back_before = times_gone_back.get();
        let output = source.next(&mut asked).unwrap();
        walked.times_the_module_went_back += times_gone_back.get() - went_back_before;
        walked.named(asked.into_refusals());
        let charged =
            reading.held() + decoders.bytes() + held.bytes() + extra.held() + accounted_for();
        let accounted = before + usize::try_from(charged).unwrap() + kept.get();
        let live = ALLOCATOR.allocated();
        let part = match output {
            None => break,
            Some(ModuleOutput::Part(part)) => part,
            Some(ModuleOutput::Settling {
                owed,
                settlement: Settlement::Part(part),
            }) => {
                owed.settled_by_the_scan();
                part
            }
            Some(_) => continue,
        };
        walked.most_uncharged = walked.most_uncharged.max(live.saturating_sub(accounted));
        walked.most_charged_to_the_reading = walked.most_charged_to_the_reading.max(reading.held());
        walked.most_charged_to_the_extra = walked.most_charged_to_the_extra.max(extra.held());
        walked.parts.push(match part.bytes {
            PartBytes::Window { offset, length } => {
                if let Some(accounts) = accounts {
                    accounts.scanned_window(ObjectWindow { offset, length });
                }
                let start = usize::try_from(offset).unwrap();
                let end = start + usize::try_from(length).unwrap();
                PartSeen::of(&file[start..end])
            }
            PartBytes::Produced(bytes) => PartSeen::of(&bytes),
            PartBytes::HeldElsewhere {
                bytes,
                offset,
                length,
            } => seen_in(&*bytes, offset, length),
            PartBytes::Regenerable(part) => {
                walked.most_state_beyond_what_was_stated = walked
                    .most_state_beyond_what_was_stated
                    .max(state_beyond_what_is_stated(&*part, || {
                        reading.spare_held() + extra.spare_held()
                    }));
                seen_in(&*part, 0, part.length())
            }
            PartBytes::Decoded { kept, from, .. } => {
                if let (Some(accounts), ReadFrom::TheObject(lies)) = (accounts, from) {
                    accounts.scanned(*lies);
                }
                seen_in(&*kept, 0, kept.length())
            }
            PartBytes::Kept(kept) | PartBytes::KeptCopy { kept, .. } => {
                seen_in(&*kept, 0, kept.length())
            }
        });
    }
    walked
}

fn seen_in(bytes: &(impl ObjectBytes + ?Sized), offset: u64, length: u64) -> PartSeen {
    let mut whole = vec![0u8; usize::try_from(length).unwrap()];
    bytes.read_at(offset, &mut whole).unwrap();
    PartSeen::of(&whole)
}

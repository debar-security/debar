use debar_formats::{
    AccountsForItself, AfterTheEntry, ContainerEntry, EncryptedContent, Fact, FeatureSwitch,
    FormatModule, HeaderCheck, Limit, MacroLanguage, ModuleContext, ModuleError, ModuleOutput,
    Object, Part, PartBytes, PartOutcome, PartRole, PartSource, Regenerable, Residence, Stage,
    StoreError, StoreFault, TrustJudged, TrustJudgement, bytes_held_by, nothing_left_unopened,
};
use debar_image::{
    Argument, ArgumentRange, Arithmetic, BuildError, ByteSet, CERTIFICATE_KEY_IDENTIFIER_LENGTH,
    Category, CertificateRule, CertificateTrust, Comparison, ContentSubsignature, EmbeddedObject,
    EngineAlert, EngineFeature, Expression, FoundAtAnOffset, FoundBy, GlobalSpan, HeldStarts,
    HookRules, HostCall, Hosts, ImageBuilder, Indicator, KindDescription, LogicalConditions,
    LogicalOutcome, LogicalSignature, MagicTable, MaskedByte, NameClasses, ObjectKind,
    OffsetsRecorded, Operand, OwnBytes, Pattern, PatternElement, PatternOutcome, PatternSignature,
    Placement, PointerNumbering, ProgramBody, ProgramFunction, ProgramGlobals, ProgramInstruction,
    ProgramKind, ProgramRules, RecognitionRank, SectionRecord, SignatureGroup, SignatureProgram,
    Subsignature, TypeFinding, TypingRules, Width, X86InstructionRecord,
};
use debar_matching::{ByteWork, WorkMeter};
use debar_platform::input::{InputError, ObjectBytes};
use std::cell::{Cell, RefCell};
use std::sync::atomic::{AtomicU64, Ordering};

pub static READS_GOING_BACK: AtomicU64 = AtomicU64::new(0);
pub static READS_OF_REGENERATED_PARTS: AtomicU64 = AtomicU64::new(0);
pub static READING_STATE_BYTES_HELD: AtomicU64 = AtomicU64::new(0);
pub static MOST_READING_STATE_BYTES_HELD: AtomicU64 = AtomicU64::new(0);
pub static READING_STATES_MADE: AtomicU64 = AtomicU64::new(0);
pub const READING_STATE_LENGTH: u64 = 64 * 1024;

pub const TEST_CONTAINER: ObjectKind = ObjectKind::MicrosoftSzdd;
pub const FOUND_TEST_CONTAINER: ObjectKind = ObjectKind::SelfExtracting;
pub const MAGIC: &[u8] = b"TOYC";
pub const HEADER_LENGTH: u64 = 8;
pub const VIEWED_AS: ObjectKind = ObjectKind::Text;
pub const GENERIC: SignatureGroup = SignatureGroup(0);
pub const RECOGNITION: SignatureGroup = SignatureGroup(15);
const MOST_FOUND_AT_OFFSETS: u32 = 10;

pub const WINDOW: u8 = b'W';
pub const PRODUCED: u8 = b'P';
pub const INVERTED: u8 = b'N';
const INVERTED_CHILD: u8 = 0;
const INVERTED_VIEW: u8 = 1;
pub const REPEATED: u8 = b'R';
pub const REGENERATED: u8 = b'G';
pub const CHARGED: u8 = b'C';
pub const KEPT: u8 = b'K';
pub const KEPT_BEYOND_THE_REFERENCE: u8 = b'L';
pub const PRODUCED_BEYOND_THE_REFERENCE: u8 = b'p';
pub const DECODED: u8 = b'D';
pub const STORED: u8 = b'S';
pub const STREAMED: u8 = b's';
pub const STREAMED_WITH_A_READING_STATE: u8 = b'h';
pub const BEYOND_THE_REFERENCE: u8 = b'O';
pub const READ_BEYOND_THE_REFERENCE: u8 = b'X';
pub const MOST_READS_BEYOND_THE_REFERENCE: u64 = 16;
pub const VIEW: u8 = b'V';
pub const ENTRY: u8 = b'E';
pub const FACT: u8 = b'F';
pub const ADMIT: u8 = b'A';
pub const QUIET_LIMIT: u8 = b'Q';
pub const ADDED_SCAN_TIME_SPENT: u8 = b'H';
pub const ADDED_SCAN_TIME_SPENT_QUIETLY: u8 = b'I';
pub const READ_PAST_ITS_END: u8 = b'Z';
pub const WINDOW_PAST_ITS_OBJECT: u8 = b'Y';
pub const MANY_ENTRIES: u8 = b'M';
pub const MOST_ENTRIES_AT_ONCE: u64 = 1_024;
pub const TRUSTED_BY_ITS_SIGNATURE: u8 = b'T';
pub const TRUSTED_WITH_ITS_TABLE_HELD: u8 = b't';
pub const KEPT_UNTIL_THE_END: u8 = b'U';
pub const MOST_BYTES_KEPT_UNTIL_THE_END: u64 = 8 * 1024 * 1024;
pub const ONE_BYTE_READS: u8 = b'B';
pub const SCAN_TIME_SPENT_WHILE_THE_WALK_GOES_ON: u8 = b'J';
pub const ENTRY_AFTER_THE_SCAN_TIME_IS_SPENT: u8 = b'j';
pub const FAILURE_AFTER_THE_SCAN_TIME_IS_SPENT: u8 = b'k';
const FAILURE_BESIDE_A_SCAN_TIME_REFUSAL: u8 = b'r';
pub const DAMAGED_AFTER_THE_SCAN_TIME: u8 = 0;
pub const READ_PAST_ITS_END_AFTER_THE_SCAN_TIME: u8 = 1;
pub const UNREADABLE_AFTER_THE_SCAN_TIME: u8 = 2;
pub const MOST_CHARGES_TO_SPEND_THE_SCAN_TIME: u32 = 1 << 20;
pub const END: u8 = b'.';

pub struct TestContainer {
    stage: Stage,
    lists_certificates: bool,
    one_byte_reads_counted_in: Option<&'static AtomicU64>,
}

impl TestContainer {
    pub const fn counting_one_byte_reads_in(
        one_byte_reads_done: &'static AtomicU64,
        lists_certificates: bool,
    ) -> Self {
        Self {
            stage: Stage::BeforeOwnBytes,
            lists_certificates,
            one_byte_reads_counted_in: Some(one_byte_reads_done),
        }
    }
}

pub static TEST_CONTAINER_MODULE: TestContainer = TestContainer {
    stage: Stage::BeforeOwnBytes,
    lists_certificates: false,
    one_byte_reads_counted_in: None,
};

pub static OWN_BYTES_FIRST_TEST_CONTAINER_MODULE: TestContainer = TestContainer {
    stage: Stage::AfterOwnBytes,
    lists_certificates: false,
    one_byte_reads_counted_in: None,
};

pub static SIGNED_TEST_CONTAINER_MODULE: TestContainer = TestContainer {
    stage: Stage::BeforeOwnBytes,
    lists_certificates: true,
    one_byte_reads_counted_in: None,
};

impl FormatModule for TestContainer {
    fn kinds(&self) -> &[ObjectKind] {
        &[TEST_CONTAINER]
    }

    fn stage(&self) -> Stage {
        self.stage
    }

    fn accounts_for_itself(&self) -> AccountsForItself<'_> {
        AccountsForItself::NotYet {
            listed_as: "a module of a test",
        }
    }

    fn feature_switch(&self) -> Option<FeatureSwitch> {
        self.lists_certificates.then_some(FeatureSwitch {
            feature: EngineFeature::ExecutableCertificates,
            left_unopened_when_off: nothing_left_unopened,
        })
    }

    fn open<'o>(
        &self,
        object: Object<'o>,
        _context: &mut ModuleContext,
    ) -> Result<Box<dyn PartSource<'o> + 'o>, ModuleError> {
        Ok(Box::new(Records {
            object,
            at: HEADER_LENGTH,
            entries: 0,
            entries_left: 0,
            lists_certificates: self.lists_certificates,
            kept_until_the_end: Vec::new(),
            one_byte_reads_counted_in: self.one_byte_reads_counted_in,
        }))
    }

    fn header_check(
        &self,
        from: &Object<'_>,
        _entries: &mut dyn FnMut(ContainerEntry) -> AfterTheEntry,
    ) -> Result<HeaderCheck, ModuleError> {
        let mut header = [0u8; 8];
        if from.length() < HEADER_LENGTH {
            return Ok(HeaderCheck::HoldsNothingOfItsFormat {
                because: "no test container",
            });
        }
        from.read_at(0, &mut header)?;
        let (magic, declared) = header.split_at(MAGIC.len());
        let length = u64::from(u32::from_le_bytes(declared.try_into().unwrap_or([0; 4])));
        if magic != MAGIC || length < HEADER_LENGTH {
            return Ok(HeaderCheck::HoldsNothingOfItsFormat {
                because: "no test container",
            });
        }
        Ok(HeaderCheck::Holds { length })
    }
}

fn kept<'o>(bytes: &[u8], context: &mut ModuleContext) -> Result<ModuleOutput<'o>, ModuleError> {
    let mut production = context.produce()?;
    production.write(bytes)?;
    Ok(PartBytes::Kept(production.finished()).into_part(None))
}

fn kept_beyond_the_reference<'o>(
    bytes: &[u8],
    context: &mut ModuleContext,
) -> Result<ModuleOutput<'o>, ModuleError> {
    let mut production = context.produce_beyond_the_reference()?;
    production.write(bytes)?;
    Ok(ModuleOutput::Part(Part {
        bytes: PartBytes::Kept(production.finished()),
        role: PartRole::Child {
            kind: None,
            found_by: FoundBy::DebarAlone,
        },
    }))
}

fn held_beyond_the_reference<'o>(
    tag: u8,
    bytes: Vec<u8>,
    context: &mut ModuleContext,
) -> Result<ModuleOutput<'o>, ModuleError> {
    if tag == KEPT_BEYOND_THE_REFERENCE {
        return kept_beyond_the_reference(&bytes, context);
    }
    Ok(ModuleOutput::Part(Part {
        bytes: PartBytes::Produced(bytes),
        role: PartRole::Child {
            kind: None,
            found_by: FoundBy::DebarAlone,
        },
    }))
}

struct Records<'o> {
    object: Object<'o>,
    at: u64,
    entries: u64,
    entries_left: u64,
    lists_certificates: bool,
    kept_until_the_end: Vec<std::rc::Rc<dyn ObjectBytes>>,
    one_byte_reads_counted_in: Option<&'static AtomicU64>,
}

impl<'o> PartSource<'o> for Records<'o> {
    fn next(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        self.next_record(context)
    }
}

struct JudgedTrustedWithItsTable<'o> {
    certificate_table: PartBytes<'o>,
}

impl<'o> TrustJudgement<'o> for JudgedTrustedWithItsTable<'o> {
    fn judged(
        self: Box<Self>,
        _context: &mut ModuleContext,
    ) -> Result<TrustJudged<'o>, StoreFault> {
        Ok(TrustJudged::Trusted {
            certificate_table: Part {
                bytes: self.certificate_table,
                role: PartRole::Child {
                    kind: None,
                    found_by: FoundBy::TheReference,
                },
            },
        })
    }
}

struct JudgedWithItsTableHeld {
    certificate_table: Vec<u8>,
}

impl<'o> TrustJudgement<'o> for JudgedWithItsTableHeld {
    fn judged(self: Box<Self>, context: &mut ModuleContext) -> Result<TrustJudged<'o>, StoreFault> {
        let mut production = match context.produce_out_of_memory() {
            Ok(production) => production,
            Err(error) => return trust_declined_by_the_store(error, context),
        };
        if let Err(error) = production.write(&self.certificate_table) {
            return trust_declined_by_the_store(error, context);
        }
        Ok(TrustJudged::Trusted {
            certificate_table: Part {
                bytes: PartBytes::Kept(production.finished()),
                role: PartRole::Child {
                    kind: None,
                    found_by: FoundBy::TheReference,
                },
            },
        })
    }
}

fn trust_declined_by_the_store<'o>(
    error: StoreError,
    context: &mut ModuleContext,
) -> Result<TrustJudged<'o>, StoreFault> {
    match error {
        StoreError::Refused(limit) => {
            context.trust_declined_for(limit);
            Ok(TrustJudged::NotTrusted)
        }
        StoreError::Fault(fault) => Err(fault),
    }
}

fn is_about_certificates(output: &ModuleOutput<'_>) -> bool {
    matches!(
        output,
        ModuleOutput::EmbeddedCertificate(_) | ModuleOutput::EveryEmbeddedCertificateRead { .. }
    )
}

impl<'o> Records<'o> {
    fn one_of_many_entries(&mut self) -> Option<ModuleOutput<'o>> {
        if self.entries_left == 0 {
            return None;
        }
        self.entries_left = self.entries_left.saturating_sub(1);
        Some(ModuleOutput::Entry(ContainerEntry {
            name: None,
            compressed_size: 0,
            real_size: 0,
            encrypted: false,
            position: self.entries,
            stated_check: None,
        }))
    }

    fn around_the_scan_time(
        &mut self,
        tag: u8,
        record_at: u64,
        context: &mut ModuleContext,
    ) -> Result<ModuleOutput<'o>, ModuleError> {
        if tag == FAILURE_AFTER_THE_SCAN_TIME_IS_SPENT {
            let failure = self.byte()?;
            self.scan_time_spent(context);
            return Err(self.failure_after_the_scan_time(failure, record_at));
        }
        if tag == FAILURE_BESIDE_A_SCAN_TIME_REFUSAL {
            let failure = self.byte()?;
            context.reached_silently(Limit::ScanTime);
            return Err(self.failure_after_the_scan_time(failure, record_at));
        }
        let size = self.number()?;
        self.scan_time_spent(context);
        Ok(self.entry_of_size(size))
    }

    fn next_record(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        if context.last_part() == Some(PartOutcome::Refused(Limit::MostFiles)) {
            return Ok(None);
        }
        loop {
            if let Some(entry) = self.one_of_many_entries() {
                return Ok(Some(entry));
            }
            if self.at >= self.object.length() {
                return Ok(None);
            }
            let record_at = self.at;
            let tag = self.byte()?;
            if self.acted_on_without_output(tag, context)? {
                continue;
            }
            let output = match tag {
                WINDOW => {
                    let offset = self.number()?;
                    let length = self.number()?;
                    self.part(PartBytes::Window { offset, length }, None)
                }
                WINDOW_PAST_ITS_OBJECT => {
                    let offset = self.object.length().saturating_add(1);
                    PartBytes::Window { offset, length: 1 }.into_part(None)
                }
                PRODUCED => {
                    let length = self.short()?;
                    within_the_room(self.bytes(length)?, context).into_part(None)
                }
                INVERTED => {
                    let role = self.byte()?;
                    let length = self.short()?;
                    let inverted = self.bytes(length)?.iter().map(|byte| !byte).collect();
                    let viewed_as = (role == INVERTED_VIEW).then_some(VIEWED_AS);
                    within_the_room(inverted, context).into_part(viewed_as)
                }
                REPEATED => self.repeated(record_at, context)?,
                STORED => {
                    let (offset, length) = self.stored_span(record_at)?;
                    self.part(PartBytes::Window { offset, length }, None)
                }
                STREAMED => self.streamed(record_at)?,
                STREAMED_WITH_A_READING_STATE => self.streamed_with_a_reading_state(record_at)?,
                BEYOND_THE_REFERENCE => self.found_beyond_the_reference(record_at)?,
                READ_BEYOND_THE_REFERENCE => {
                    self.read_beyond_the_reference(context)?;
                    continue;
                }
                REGENERATED | DECODED | CHARGED => self.regenerated(tag, context)?.into_part(None),
                KEPT => kept(&self.counted_bytes()?, context)?,
                KEPT_BEYOND_THE_REFERENCE | PRODUCED_BEYOND_THE_REFERENCE => {
                    held_beyond_the_reference(tag, self.counted_bytes()?, context)?
                }
                VIEW => {
                    let offset = self.number()?;
                    let length = self.number()?;
                    self.part(PartBytes::Window { offset, length }, Some(VIEWED_AS))
                }
                ENTRY => self.entry()?,
                FAILURE_AFTER_THE_SCAN_TIME_IS_SPENT
                | FAILURE_BESIDE_A_SCAN_TIME_REFUSAL
                | ENTRY_AFTER_THE_SCAN_TIME_IS_SPENT => {
                    self.around_the_scan_time(tag, record_at, context)?
                }
                TRUSTED_BY_ITS_SIGNATURE | TRUSTED_WITH_ITS_TABLE_HELD => {
                    self.trusted(tag, context)?
                }
                KEPT_UNTIL_THE_END if self.lists_certificates => {
                    self.byte()?;
                    self.number()?;
                    continue;
                }
                KEPT_UNTIL_THE_END => match self.kept_until_the_end(context)? {
                    Some(output) => output,
                    None => return Ok(None),
                },
                FACT => {
                    let code = self.byte()?;
                    if !context.facts_wanted() {
                        continue;
                    }
                    ModuleOutput::Fact(fact_of(code))
                }
                ADMIT => {
                    let needed = self.number()?;
                    if context.admit(needed).is_err() {
                        return Ok(None);
                    }
                    continue;
                }
                END => return Ok(None),
                _ => return Err(ModuleError::Damaged { at: record_at }),
            };
            if self.lists_certificates && !is_about_certificates(&output) {
                continue;
            }
            return Ok(Some(output));
        }
    }
}

fn fits_a_part(bytes: u64, context: &ModuleContext) -> bool {
    context.room_to_decode().is_none_or(|room| bytes <= room)
        && context.residence_of(bytes) == Residence::Held
}

fn within_the_room<'o>(produced: Vec<u8>, context: &ModuleContext) -> PartBytes<'o> {
    if fits_a_part(bytes_held_by(&produced), context) {
        PartBytes::Produced(produced)
    } else {
        PartBytes::Regenerable(Box::new(KeptBytes(produced)))
    }
}

struct KeptBytes(Vec<u8>);

impl Regenerable for KeptBytes {
    fn release_reading_state(&self) {}

    fn most_reading_state_bytes(&self) -> u64 {
        0
    }
}

impl ObjectBytes for KeptBytes {
    fn length(&self) -> u64 {
        self.0.as_slice().length()
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.0.as_slice().read_at(offset, into)
    }
}

trait IntoPart<'o> {
    fn into_part(self, viewed_as: Option<ObjectKind>) -> ModuleOutput<'o>;
}

impl<'o> IntoPart<'o> for PartBytes<'o> {
    fn into_part(self, viewed_as: Option<ObjectKind>) -> ModuleOutput<'o> {
        let role = match viewed_as {
            Some(matched_as) => PartRole::View {
                matched_as,
                of: debar_formats::ViewOf::TheObject,
            },
            None => PartRole::Child {
                kind: None,
                found_by: FoundBy::TheReference,
            },
        };
        ModuleOutput::Part(Part { bytes: self, role })
    }
}

impl<'o> Records<'o> {
    fn found_beyond_the_reference(
        &mut self,
        record_at: u64,
    ) -> Result<ModuleOutput<'o>, ModuleError> {
        let length = self.number()?;
        let offset = self.at;
        self.at = offset
            .checked_add(length)
            .ok_or(ModuleError::Damaged { at: record_at })?;
        Ok(ModuleOutput::Part(Part {
            bytes: PartBytes::Window { offset, length },
            role: PartRole::Child {
                kind: None,
                found_by: FoundBy::DebarAlone,
            },
        }))
    }

    fn stored_span(&mut self, record_at: u64) -> Result<(u64, u64), ModuleError> {
        let length = self.number()?;
        let offset = self.at;
        self.at = offset
            .checked_add(length)
            .ok_or(ModuleError::Damaged { at: record_at })?;
        Ok((offset, length))
    }

    fn streamed(&mut self, record_at: u64) -> Result<ModuleOutput<'o>, ModuleError> {
        let (offset, length) = self.stored_span(record_at)?;
        let stream = self
            .object
            .window(offset, length)
            .ok_or(ModuleError::Damaged { at: record_at })?;
        Ok(PartBytes::Regenerable(Box::new(stream)).into_part(None))
    }

    fn streamed_with_a_reading_state(
        &mut self,
        record_at: u64,
    ) -> Result<ModuleOutput<'o>, ModuleError> {
        let (offset, length) = self.stored_span(record_at)?;
        let stream = self
            .object
            .window(offset, length)
            .ok_or(ModuleError::Damaged { at: record_at })?;
        let producer = ReadWithAReadingState {
            stream,
            reading_state: RefCell::new(None),
        };
        Ok(PartBytes::Regenerable(Box::new(producer)).into_part(None))
    }

    fn regenerated(
        &mut self,
        tag: u8,
        context: &ModuleContext,
    ) -> Result<PartBytes<'o>, ModuleError> {
        let producer: Box<dyn Regenerable + 'o> = match tag {
            DECODED => {
                let filters = self.byte()?;
                Box::new(DecodedThroughFilters {
                    filters: u64::from(filters),
                    bytes: self.counted_bytes()?,
                    work: context.work(),
                })
            }
            CHARGED => Box::new(ChargedOnEveryRead {
                bytes: self.counted_bytes()?,
                work: context.work(),
            }),
            _ => Box::new(ReadsCounted {
                bytes: self.counted_bytes()?,
                last_read_ended_at: Cell::new(0),
            }),
        };
        Ok(PartBytes::Regenerable(producer))
    }

    fn read_beyond_the_reference(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<(), ModuleError> {
        let times = self.number()?.min(MOST_READS_BEYOND_THE_REFERENCE);
        let Some(work) = context.work_beyond_the_reference() else {
            return Ok(());
        };
        let again = self.object.clone().read_again_and_metered_by(work);
        let mut whole = vec![0; usize::try_from(again.length()).unwrap_or(0)];
        for _ in 0..times {
            match again.read_at(0, &mut whole) {
                Ok(()) => {}
                Err(InputError::WorkSpent) => {
                    context.reached_silently(Limit::AddedScanTime);
                    return Ok(());
                }
                Err(error) => return Err(ModuleError::Input(error)),
            }
        }
        Ok(())
    }

    fn part(&self, bytes: PartBytes<'o>, viewed_as: Option<ObjectKind>) -> ModuleOutput<'o> {
        if let PartBytes::Window { offset, length } = bytes
            && self.object.window(offset, length).is_none()
        {
            return ModuleOutput::Fact(Fact::BrokenStructure { at: offset });
        }
        bytes.into_part(viewed_as)
    }

    fn bytes(&mut self, length: u64) -> Result<Vec<u8>, ModuleError> {
        let at = self.at;
        let end = at
            .checked_add(length)
            .filter(|end| *end <= self.object.length())
            .ok_or(ModuleError::Damaged { at })?;
        let mut bytes =
            vec![0u8; usize::try_from(length).map_err(|_| ModuleError::Damaged { at })?];
        self.object.read_at(at, &mut bytes)?;
        self.at = end;
        Ok(bytes)
    }

    fn entry(&mut self) -> Result<ModuleOutput<'o>, ModuleError> {
        let name_length = u64::from(self.byte()?);
        let name = self.bytes(name_length)?;
        let size = self.number()?;
        let position = self.entries;
        self.entries = self.entries.saturating_add(1);
        Ok(ModuleOutput::Entry(ContainerEntry {
            name: Some(name),
            compressed_size: size,
            real_size: size,
            encrypted: false,
            position,
            stated_check: None,
        }))
    }

    fn failure_after_the_scan_time(&self, failure: u8, record_at: u64) -> ModuleError {
        match failure {
            READ_PAST_ITS_END_AFTER_THE_SCAN_TIME => ModuleError::Input(InputError::BeyondTheEnd {
                offset: self.object.length(),
                wanted: 1,
                length: self.object.length(),
            }),
            UNREADABLE_AFTER_THE_SCAN_TIME => ModuleError::Input(InputError::Unreadable {
                offset: record_at,
                reason: std::io::Error::other("the fault this test container injects"),
            }),
            _ => ModuleError::Damaged { at: record_at },
        }
    }

    fn entry_of_size(&mut self, size: u64) -> ModuleOutput<'o> {
        let position = self.entries;
        self.entries = self.entries.saturating_add(1);
        ModuleOutput::Entry(ContainerEntry {
            name: None,
            compressed_size: size,
            real_size: size,
            encrypted: false,
            position,
            stated_check: None,
        })
    }

    fn trusted(
        &mut self,
        tag: u8,
        context: &ModuleContext,
    ) -> Result<ModuleOutput<'o>, ModuleError> {
        if tag == TRUSTED_WITH_ITS_TABLE_HELD {
            self.trusted_with_its_table_held()
        } else {
            self.trusted_by_its_signature(context)
        }
    }

    fn trusted_with_its_table_held(&mut self) -> Result<ModuleOutput<'o>, ModuleError> {
        let certificate_table = self.counted_bytes()?;
        Ok(ModuleOutput::EveryEmbeddedCertificateRead {
            trust_judgement: Some(Box::new(JudgedWithItsTableHeld { certificate_table })),
        })
    }

    fn trusted_by_its_signature(
        &mut self,
        context: &ModuleContext,
    ) -> Result<ModuleOutput<'o>, ModuleError> {
        let table = self.counted_bytes()?;
        Ok(ModuleOutput::EveryEmbeddedCertificateRead {
            trust_judgement: Some(Box::new(JudgedTrustedWithItsTable {
                certificate_table: within_the_room(table, context),
            })),
        })
    }

    fn repeated(
        &mut self,
        record_at: u64,
        context: &ModuleContext,
    ) -> Result<ModuleOutput<'o>, ModuleError> {
        let unit_length = self.short()?;
        let unit = self.bytes(unit_length)?;
        let times = self.number()?;
        let length = unit_length
            .checked_mul(times)
            .ok_or(ModuleError::Damaged { at: record_at })?;
        let bytes = if fits_a_part(length, context) {
            PartBytes::Produced(Repeated { unit, length }.all()?)
        } else {
            PartBytes::Regenerable(Box::new(Repeated { unit, length }))
        };
        Ok(bytes.into_part(None))
    }

    fn kept_until_the_end(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        let byte = self.byte()?;
        let length = self.number()?;
        let kept_in_all = self
            .kept_until_the_end
            .iter()
            .map(|kept| kept.length())
            .fold(length, u64::saturating_add);
        if kept_in_all > MOST_BYTES_KEPT_UNTIL_THE_END || context.admit(length).is_err() {
            return Ok(None);
        }
        let mut production = context.produce()?;
        let piece = [byte; 4096];
        let mut left = length;
        while left > 0 {
            let now = left.min(4096);
            production.write(
                piece
                    .get(..usize::try_from(now).unwrap_or(0))
                    .unwrap_or_default(),
            )?;
            left = left.saturating_sub(now);
        }
        let kept = production.finished();
        self.kept_until_the_end.push(std::rc::Rc::clone(&kept));
        Ok(Some(PartBytes::Kept(kept).into_part(None)))
    }

    fn acted_on_without_output(
        &mut self,
        tag: u8,
        context: &mut ModuleContext,
    ) -> Result<bool, ModuleError> {
        match tag {
            QUIET_LIMIT => context.reached_silently(Limit::LargestVbaModule),
            ADDED_SCAN_TIME_SPENT => context.reached(Limit::AddedScanTime),
            ADDED_SCAN_TIME_SPENT_QUIETLY => context.reached_silently(Limit::AddedScanTime),
            ONE_BYTE_READS => self.read_one_byte_again_and_again()?,
            SCAN_TIME_SPENT_WHILE_THE_WALK_GOES_ON => {
                self.scan_time_spent_as_the_last_record(context);
            }
            MANY_ENTRIES => self.entries_left = self.number()?.min(MOST_ENTRIES_AT_ONCE),
            READ_PAST_ITS_END => {
                return Err(ModuleError::Input(InputError::BeyondTheEnd {
                    offset: self.object.length(),
                    wanted: 1,
                    length: self.object.length(),
                }));
            }
            _ => return Ok(false),
        }
        Ok(true)
    }

    fn scan_time_spent_as_the_last_record(&mut self, context: &ModuleContext) {
        self.scan_time_spent(context);
        self.at = self.object.length();
    }

    fn scan_time_spent(&self, context: &ModuleContext) {
        let work = context.work();
        for _ in 0..MOST_CHARGES_TO_SPEND_THE_SCAN_TIME {
            work.charge(self.object.length());
            if work.ran_out() {
                break;
            }
        }
    }

    fn read_one_byte_again_and_again(&mut self) -> Result<(), ModuleError> {
        let reads = self.number()?;
        let mut one_byte = [0u8; 1];
        for _ in 0..reads {
            self.object.read_at(0, &mut one_byte)?;
            if let Some(one_byte_reads_done) = self.one_byte_reads_counted_in {
                one_byte_reads_done.fetch_add(1, Ordering::Relaxed);
            }
        }
        Ok(())
    }

    fn counted_bytes(&mut self) -> Result<Vec<u8>, ModuleError> {
        let length = self.number()?;
        self.bytes(length)
    }

    fn byte(&mut self) -> Result<u8, ModuleError> {
        Ok(self.bytes(1)?.first().copied().unwrap_or(0))
    }

    fn short(&mut self) -> Result<u64, ModuleError> {
        let bytes = self.bytes(2)?;
        Ok(u64::from(u16::from_le_bytes(
            bytes.try_into().unwrap_or([0; 2]),
        )))
    }

    fn number(&mut self) -> Result<u64, ModuleError> {
        let bytes = self.bytes(4)?;
        Ok(u64::from(u32::from_le_bytes(
            bytes.try_into().unwrap_or([0; 4]),
        )))
    }
}

const fn fact_of(code: u8) -> Fact {
    match code {
        0 => Fact::Macros(MacroLanguage::VisualBasic),
        1 => Fact::Encrypted {
            content: EncryptedContent::Archive,
            decryptable: false,
        },
        2 => Fact::OverlappingParts,
        _ => Fact::ExecutableContent,
    }
}

struct Repeated {
    unit: Vec<u8>,
    length: u64,
}

impl Repeated {
    fn all(&self) -> Result<Vec<u8>, ModuleError> {
        let mut bytes =
            vec![0u8; usize::try_from(self.length).map_err(|_| ModuleError::Damaged { at: 0 })?];
        self.read_at(0, &mut bytes)?;
        Ok(bytes)
    }
}

impl Regenerable for Repeated {
    fn release_reading_state(&self) {}

    fn most_reading_state_bytes(&self) -> u64 {
        0
    }
}

impl ObjectBytes for Repeated {
    fn length(&self) -> u64 {
        self.length
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        let wanted = u64::try_from(into.len()).unwrap_or(u64::MAX);
        let unit_length = self.unit.as_slice().length();
        if offset
            .checked_add(wanted)
            .is_none_or(|end| end > self.length)
            || unit_length == 0
        {
            return Err(InputError::BeyondTheEnd {
                offset,
                wanted,
                length: self.length,
            });
        }
        let start = usize::try_from(offset.checked_rem(unit_length).unwrap_or(0)).unwrap_or(0);
        let mut unit_from = self.unit.get(start..).unwrap_or_default();
        let mut rest = into;
        while !rest.is_empty() {
            if unit_from.is_empty() {
                unit_from = &self.unit;
            }
            let run = unit_from.len().min(rest.len());
            let (filled, after) = rest.split_at_mut(run);
            let (copied, unit_after) = unit_from.split_at(run);
            filled.copy_from_slice(copied);
            rest = after;
            unit_from = unit_after;
        }
        Ok(())
    }
}

struct ReadWithAReadingState<'o> {
    stream: Object<'o>,
    reading_state: RefCell<Option<Vec<u8>>>,
}

impl ReadWithAReadingState<'_> {
    fn hold_a_reading_state(&self) {
        let mut state = self.reading_state.borrow_mut();
        if state.is_none() {
            *state = Some(vec![0; usize::try_from(READING_STATE_LENGTH).unwrap_or(0)]);
            READING_STATES_MADE.fetch_add(1, Ordering::Relaxed);
            let held = READING_STATE_BYTES_HELD
                .fetch_add(READING_STATE_LENGTH, Ordering::Relaxed)
                .saturating_add(READING_STATE_LENGTH);
            MOST_READING_STATE_BYTES_HELD.fetch_max(held, Ordering::Relaxed);
        }
    }
}

impl Regenerable for ReadWithAReadingState<'_> {
    fn release_reading_state(&self) {
        if self.reading_state.borrow_mut().take().is_some() {
            READING_STATE_BYTES_HELD.fetch_sub(READING_STATE_LENGTH, Ordering::Relaxed);
        }
    }

    fn most_reading_state_bytes(&self) -> u64 {
        READING_STATE_LENGTH
    }
}

impl Drop for ReadWithAReadingState<'_> {
    fn drop(&mut self) {
        self.release_reading_state();
    }
}

impl ObjectBytes for ReadWithAReadingState<'_> {
    fn length(&self) -> u64 {
        self.stream.length()
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.hold_a_reading_state();
        self.stream.read_at(offset, into)
    }

    fn read_again_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.hold_a_reading_state();
        self.stream.read_again_at(offset, into)
    }
}

struct ReadsCounted {
    bytes: Vec<u8>,
    last_read_ended_at: Cell<u64>,
}

impl Regenerable for ReadsCounted {
    fn release_reading_state(&self) {}

    fn most_reading_state_bytes(&self) -> u64 {
        0
    }
}

impl ObjectBytes for ReadsCounted {
    fn length(&self) -> u64 {
        self.bytes.as_slice().length()
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.bytes.as_slice().read_at(offset, into)?;
        READS_OF_REGENERATED_PARTS.fetch_add(1, Ordering::Relaxed);
        if offset < self.last_read_ended_at.get() {
            READS_GOING_BACK.fetch_add(1, Ordering::Relaxed);
        }
        let end = offset.saturating_add(into.length());
        self.last_read_ended_at.set(end);
        Ok(())
    }
}

struct ChargedOnEveryRead {
    bytes: Vec<u8>,
    work: WorkMeter,
}

impl Regenerable for ChargedOnEveryRead {
    fn release_reading_state(&self) {}

    fn most_reading_state_bytes(&self) -> u64 {
        0
    }
}

impl ObjectBytes for ChargedOnEveryRead {
    fn length(&self) -> u64 {
        self.bytes.as_slice().length()
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.work.charge(into.length());
        if self.work.ran_out() {
            return Err(InputError::WorkSpent);
        }
        self.bytes.as_slice().read_at(offset, into)
    }
}

struct DecodedThroughFilters {
    filters: u64,
    bytes: Vec<u8>,
    work: WorkMeter,
}

impl Regenerable for DecodedThroughFilters {
    fn release_reading_state(&self) {}

    fn most_reading_state_bytes(&self) -> u64 {
        0
    }
}

impl ObjectBytes for DecodedThroughFilters {
    fn length(&self) -> u64 {
        self.bytes.as_slice().length()
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.work.charge_bytes_within_the_budget(
            ByteWork::Decoded,
            into.length().saturating_mul(self.filters),
        )?;
        self.bytes.as_slice().read_at(offset, into)
    }
}

#[must_use]
pub fn exact(text: &[u8]) -> Pattern {
    Pattern {
        before: None,
        elements: text
            .iter()
            .map(|byte| PatternElement::Byte(MaskedByte::exactly(*byte)))
            .collect(),
        after: None,
    }
}

pub fn add_body(builder: &mut ImageBuilder, name: &str, body: &[u8]) -> Result<(), BuildError> {
    builder.add_pattern_signature(&PatternSignature {
        group: GENERIC,
        category: Category::Malware,
        placement: Placement::Anywhere,
        report_rank: 0,
        pattern: &exact(body),
        outcome: PatternOutcome::Detection {
            name,
            indicator: Indicator::Strong,
        },
    })
}

const PROGRAM_GLOBALS: i32 = 7;
const PROGRAM_CONSTANTS_AT: u32 = 16;
const PROGRAM_NAME_AT: u32 = 8;
const A_READ_THAT_FAILS: u64 = 0xffff_ffff;

fn program_constant(index: u32) -> Operand {
    Operand::Frame(PROGRAM_CONSTANTS_AT.saturating_add(index.saturating_mul(8)))
}

fn reading_backward_then_naming(name: &str, last_offset: u32) -> ProgramBody {
    let mut globals = vec![0u8; 8];
    globals.extend_from_slice(name.as_bytes());
    globals.push(0);
    let length = |bytes: usize| u32::try_from(bytes).unwrap_or(u32::MAX);
    let constants = vec![
        u64::from(last_offset),
        0,
        1,
        (u64::from(PROGRAM_GLOBALS.cast_unsigned()) << 32) | u64::from(PROGRAM_NAME_AT),
        u64::from(length(name.len())),
    ];
    let frame_bytes =
        PROGRAM_CONSTANTS_AT.saturating_add(length(constants.len()).saturating_mul(8));
    let word = |value: Operand| Argument {
        value,
        width: Width::Word,
        to: 0,
    };
    ProgramBody {
        globals: ProgramGlobals {
            length: length(globals.len()),
            spans: vec![GlobalSpan {
                offset: 0,
                bytes: globals,
            }],
        },
        functions: vec![ProgramFunction {
            frame_bytes,
            constants_at: PROGRAM_CONSTANTS_AT,
            constants,
            instructions: vec![
                ProgramInstruction::Copy {
                    width: Width::Word,
                    destination: 0,
                    source: program_constant(0),
                },
                ProgramInstruction::Host {
                    call: HostCall::ObjectByteAt,
                    width: Width::Word,
                    destination: 8,
                    arguments: ArgumentRange { first: 0, count: 1 },
                },
                ProgramInstruction::Compare {
                    comparison: Comparison::Equal,
                    width: Width::Word,
                    destination: 12,
                    left: Operand::Frame(0),
                    right: program_constant(1),
                },
                ProgramInstruction::Branch {
                    condition: Operand::Frame(12),
                    if_set: 6,
                    if_clear: 4,
                },
                ProgramInstruction::Arithmetic {
                    operation: Arithmetic::Subtract,
                    width: Width::Word,
                    destination: 0,
                    left: Operand::Frame(0),
                    right: program_constant(2),
                },
                ProgramInstruction::Jump { to: 1 },
                ProgramInstruction::Host {
                    call: HostCall::ReportDetection,
                    width: Width::Word,
                    destination: 8,
                    arguments: ArgumentRange { first: 1, count: 2 },
                },
                ProgramInstruction::ReturnNothing,
            ],
            arguments: vec![
                word(Operand::Frame(0)),
                Argument {
                    value: program_constant(3),
                    width: Width::Double,
                    to: 0,
                },
                word(program_constant(4)),
            ],
        }],
    }
}

fn reading_every_byte_then_naming(name: &str) -> ProgramBody {
    let mut globals = vec![0u8; 8];
    globals.extend_from_slice(name.as_bytes());
    globals.push(0);
    let length = |bytes: usize| u32::try_from(bytes).unwrap_or(u32::MAX);
    let constants = vec![
        A_READ_THAT_FAILS,
        1,
        (u64::from(PROGRAM_GLOBALS.cast_unsigned()) << 32) | u64::from(PROGRAM_NAME_AT),
        u64::from(length(name.len())),
    ];
    let frame_bytes =
        PROGRAM_CONSTANTS_AT.saturating_add(length(constants.len()).saturating_mul(8));
    ProgramBody {
        globals: ProgramGlobals {
            length: length(globals.len()),
            spans: vec![GlobalSpan {
                offset: 0,
                bytes: globals,
            }],
        },
        functions: vec![ProgramFunction {
            frame_bytes,
            constants_at: PROGRAM_CONSTANTS_AT,
            constants,
            instructions: vec![
                ProgramInstruction::Host {
                    call: HostCall::ObjectByteAt,
                    width: Width::Word,
                    destination: 8,
                    arguments: ArgumentRange { first: 0, count: 1 },
                },
                ProgramInstruction::Compare {
                    comparison: Comparison::Equal,
                    width: Width::Word,
                    destination: 12,
                    left: Operand::Frame(8),
                    right: program_constant(0),
                },
                ProgramInstruction::Branch {
                    condition: Operand::Frame(12),
                    if_set: 5,
                    if_clear: 3,
                },
                ProgramInstruction::Arithmetic {
                    operation: Arithmetic::Add,
                    width: Width::Word,
                    destination: 0,
                    left: Operand::Frame(0),
                    right: program_constant(1),
                },
                ProgramInstruction::Jump { to: 0 },
                ProgramInstruction::Host {
                    call: HostCall::ReportDetection,
                    width: Width::Word,
                    destination: 8,
                    arguments: ArgumentRange { first: 1, count: 2 },
                },
                ProgramInstruction::ReturnNothing,
            ],
            arguments: vec![
                Argument {
                    value: Operand::Frame(0),
                    width: Width::Word,
                    to: 0,
                },
                Argument {
                    value: program_constant(2),
                    width: Width::Double,
                    to: 0,
                },
                Argument {
                    value: program_constant(3),
                    width: Width::Word,
                    to: 0,
                },
            ],
        }],
    }
}

pub fn add_program_reading_every_byte(
    builder: &mut ImageBuilder,
    name: &str,
    trigger: &[u8],
) -> Result<(), BuildError> {
    add_triggered_program(builder, reading_every_byte_then_naming(name), trigger)
}

pub fn add_program_reading_every_byte_backward_from(
    builder: &mut ImageBuilder,
    name: &str,
    trigger: &[u8],
    last_offset: u32,
) -> Result<(), BuildError> {
    add_triggered_program(
        builder,
        reading_backward_then_naming(name, last_offset),
        trigger,
    )
}

fn add_triggered_program(
    builder: &mut ImageBuilder,
    body: ProgramBody,
    trigger: &[u8],
) -> Result<(), BuildError> {
    builder.set_program_rules(ProgramRules {
        hooks: HookRules::default(),
        pointers: PointerNumbering {
            globals: PROGRAM_GLOBALS,
            first_buffer: 8,
            first_frame: -1,
            frame_step: -1,
            renumbered_on_return: true,
        },
        facts: Vec::new(),
        section_record: SectionRecord::default(),
        instruction_record: X86InstructionRecord::default(),
        largest_buffer: 1 << 30,
        most_active_frames: 10_001,
        largest_frame: 65_535,
        name_classes: NameClasses {
            by_prefix: Vec::new(),
            otherwise: Indicator::Strong,
        },
    });
    let program = builder.add_signature_program(SignatureProgram {
        identifier: format!("reading-{}.cbc", String::from_utf8_lossy(trigger)),
        kind: ProgramKind::Logical,
        from_signed_container: true,
        triggered: true,
        proven_inert: false,
        body: Some(body),
    })?;
    builder.add_logical_signature(&LogicalSignature {
        outcome: LogicalOutcome::RunProgram(program),
        group: GENERIC,
        category: Category::Malware,
        name: "Test.Trigger",
        indicator: Indicator::Strong,
        expression: &Expression::Subsignature {
            index: 0,
            count: None,
        },
        subsignatures: &[Subsignature::Content(ContentSubsignature {
            in_either_case: false,
            placement: Placement::Anywhere,
            patterns: vec![exact(trigger)],
        })],
        conditions: &LogicalConditions::default(),
    })
}

pub fn describe(builder: &mut ImageBuilder, kind: ObjectKind, found: Option<FoundAtAnOffset>) {
    builder.describe_object_kind(
        kind,
        KindDescription {
            format_name: format!("{kind:?}"),
            groups: vec![GENERIC],
            recognition: RecognitionRank {
                priority: u32::from(kind.code()),
                always_replaces: found.is_some(),
                ..RecognitionRank::default()
            },
            own_bytes: OwnBytes::Matched {
                as_kind: None,
                recognising_types: true,
            },
            matched_again_as: None,
            found_in_full_scan_retypes: Vec::new(),
            found_at_an_offset: found,
            executable: false,
        },
    );
}

pub fn describe_a_test_container_found_by_debar_alone(
    builder: &mut ImageBuilder,
    kind: ObjectKind,
) -> Result<(), BuildError> {
    builder.describe_object_kind(
        kind,
        KindDescription {
            format_name: format!("{kind:?}"),
            groups: vec![GENERIC],
            recognition: RecognitionRank {
                left_for_the_full_scan: true,
                found_by: FoundBy::DebarAlone,
                ..RecognitionRank::default()
            },
            own_bytes: OwnBytes::Matched {
                as_kind: None,
                recognising_types: false,
            },
            matched_again_as: None,
            found_in_full_scan_retypes: Vec::new(),
            found_at_an_offset: Some(FoundAtAnOffset::Embedded {
                object: EmbeddedObject {
                    scanned_as: TEST_CONTAINER,
                    starts_before_the_match: 0,
                    recorded: OffsetsRecorded::UpToTheTypingRulesCount,
                    held_starts: HeldStarts::CompletingStartFirst,
                },
                hosts: Hosts::Any,
            }),
            executable: false,
        },
    );
    builder.add_pattern_signature(&PatternSignature {
        group: RECOGNITION,
        category: Category::Malware,
        placement: Placement::Anywhere,
        report_rank: 0,
        pattern: &exact(MAGIC),
        outcome: PatternOutcome::TypeFound(TypeFinding {
            found: kind,
            required: None,
        }),
    })
}

pub fn signed_test_container_image_builder() -> Result<ImageBuilder, BuildError> {
    let mut builder = test_container_image_builder()?;
    builder.set_engine_features(&[
        EngineFeature::ArchiveSzdd,
        EngineFeature::ExecutableCertificates,
    ]);
    builder.add_certificate_rule(CertificateRule {
        reported_name: "Test.Trust".to_owned(),
        indicator: Indicator::Strong,
        trust: CertificateTrust::Trusted,
        subject: [1; CERTIFICATE_KEY_IDENTIFIER_LENGTH],
        serial: [1; CERTIFICATE_KEY_IDENTIFIER_LENGTH],
        compares_serial: false,
        modulus: vec![0xc5; 128],
        exponent: 65537,
        code_signing: true,
        time_stamping: true,
        certificate_signing: true,
        not_before: 0,
    });
    Ok(builder)
}

pub fn test_container_image_builder() -> Result<ImageBuilder, BuildError> {
    let mut builder = ImageBuilder::new();
    builder.set_typing(TypingRules {
        prefix_length: 16,
        recognition_group: Some(RECOGNITION),
        entries_beyond_the_reference: 0,
        recognition_beyond_the_reference: None,
        text_bytes: ByteSet::of(0x20..=0x7e),
        wide_text_retry: None,
        most_found_at_offsets: MOST_FOUND_AT_OFFSETS,
    });
    builder.add_type_magic(MagicTable::Files, 0, MAGIC, TEST_CONTAINER);
    for kind in [ObjectKind::Text, ObjectKind::BinaryData, TEST_CONTAINER] {
        describe(&mut builder, kind, None);
    }
    describe(
        &mut builder,
        FOUND_TEST_CONTAINER,
        Some(FoundAtAnOffset::Embedded {
            object: EmbeddedObject {
                scanned_as: TEST_CONTAINER,
                starts_before_the_match: 0,
                recorded: OffsetsRecorded::UpToTheTypingRulesCount,
                held_starts: HeldStarts::CompletingStartFirst,
            },
            hosts: Hosts::NotIn(vec![TEST_CONTAINER]),
        }),
    );
    builder.add_pattern_signature(&PatternSignature {
        group: RECOGNITION,
        category: Category::Malware,
        placement: Placement::Anywhere,
        report_rank: 0,
        pattern: &exact(MAGIC),
        outcome: PatternOutcome::TypeFound(TypeFinding {
            found: FOUND_TEST_CONTAINER,
            required: None,
        }),
    })?;
    for (alert, name) in [
        (EngineAlert::RecursionLimitExceeded, "Test.Limits.Recursion"),
        (EngineAlert::FileCountLimitExceeded, "Test.Limits.Files"),
        (EngineAlert::ScanSizeLimitExceeded, "Test.Limits.ScanSize"),
        (EngineAlert::FileSizeLimitExceeded, "Test.Limits.FileSize"),
    ] {
        builder.name_engine_alert(alert, name, Indicator::PotentiallyUnwanted)?;
    }
    Ok(builder)
}

pub struct ContainerWriter {
    bytes: Vec<u8>,
}

impl Default for ContainerWriter {
    fn default() -> Self {
        Self::new()
    }
}

impl ContainerWriter {
    #[must_use]
    pub fn new() -> Self {
        let mut bytes = MAGIC.to_vec();
        bytes.extend_from_slice(&[0; 4]);
        Self { bytes }
    }

    #[must_use]
    pub fn length(&self) -> u64 {
        self.bytes.as_slice().length()
    }

    #[must_use]
    pub fn window(mut self, offset: u64, length: u64) -> Self {
        self.bytes.push(WINDOW);
        self.number(offset).number(length)
    }

    #[must_use]
    pub fn view(mut self, offset: u64, length: u64) -> Self {
        self.bytes.push(VIEW);
        self.number(offset).number(length)
    }

    #[must_use]
    pub fn produced(mut self, bytes: &[u8]) -> Self {
        self.bytes.push(PRODUCED);
        self.short(bytes.len()).raw(bytes)
    }

    #[must_use]
    pub fn inverted(mut self, bytes: &[u8]) -> Self {
        self.bytes.extend_from_slice(&[INVERTED, INVERTED_CHILD]);
        let inverted: Vec<u8> = bytes.iter().map(|byte| !byte).collect();
        self.short(bytes.len()).raw(&inverted)
    }

    #[must_use]
    pub fn inverted_view(mut self, bytes: &[u8]) -> Self {
        self.bytes.extend_from_slice(&[INVERTED, INVERTED_VIEW]);
        let inverted: Vec<u8> = bytes.iter().map(|byte| !byte).collect();
        self.short(bytes.len()).raw(&inverted)
    }

    #[must_use]
    pub fn repeated(mut self, unit: &[u8], times: u32) -> Self {
        self.bytes.push(REPEATED);
        self.short(unit.len()).raw(unit).number(u64::from(times))
    }

    #[must_use]
    pub fn trusted_by_its_signature(mut self, certificate_table: &[u8]) -> Self {
        self.bytes.push(TRUSTED_BY_ITS_SIGNATURE);
        self.number(certificate_table.length())
            .raw(certificate_table)
    }

    #[must_use]
    pub fn trusted_with_its_table_held(mut self, certificate_table: &[u8]) -> Self {
        self.bytes.push(TRUSTED_WITH_ITS_TABLE_HELD);
        self.number(certificate_table.length())
            .raw(certificate_table)
    }

    #[must_use]
    pub fn kept_until_the_end(mut self, byte: u8, length: u64) -> Self {
        self.bytes.extend_from_slice(&[KEPT_UNTIL_THE_END, byte]);
        self.number(length)
    }

    #[must_use]
    pub fn stored(mut self, bytes: &[u8]) -> Self {
        self.bytes.push(STORED);
        self.number(bytes.length()).raw(bytes)
    }

    #[must_use]
    pub fn streamed(mut self, bytes: &[u8]) -> Self {
        self.bytes.push(STREAMED);
        self.number(bytes.length()).raw(bytes)
    }

    #[must_use]
    pub fn streamed_with_a_reading_state(mut self, bytes: &[u8]) -> Self {
        self.bytes.push(STREAMED_WITH_A_READING_STATE);
        self.number(bytes.length()).raw(bytes)
    }

    #[must_use]
    pub fn beyond_the_reference(mut self, bytes: &[u8]) -> Self {
        self.bytes.push(BEYOND_THE_REFERENCE);
        self.number(bytes.length()).raw(bytes)
    }

    #[must_use]
    pub fn read_beyond_the_reference(mut self, times: u32) -> Self {
        self.bytes.push(READ_BEYOND_THE_REFERENCE);
        self.number(u64::from(times))
    }

    #[must_use]
    pub fn regenerated(mut self, bytes: &[u8]) -> Self {
        self.bytes.push(REGENERATED);
        self.number(bytes.length()).raw(bytes)
    }

    #[must_use]
    pub fn decoded_through_filters(mut self, bytes: &[u8], filters: u8) -> Self {
        self.bytes.push(DECODED);
        self.bytes.push(filters);
        self.number(bytes.length()).raw(bytes)
    }

    #[must_use]
    pub fn kept(mut self, bytes: &[u8]) -> Self {
        self.bytes.push(KEPT);
        self.number(bytes.length()).raw(bytes)
    }

    #[must_use]
    pub fn kept_beyond_the_reference(mut self, bytes: &[u8]) -> Self {
        self.bytes.push(KEPT_BEYOND_THE_REFERENCE);
        self.number(bytes.length()).raw(bytes)
    }

    #[must_use]
    pub fn produced_beyond_the_reference(mut self, bytes: &[u8]) -> Self {
        self.bytes.push(PRODUCED_BEYOND_THE_REFERENCE);
        self.number(bytes.length()).raw(bytes)
    }

    #[must_use]
    pub fn charged_on_every_read(mut self, bytes: &[u8]) -> Self {
        self.bytes.push(CHARGED);
        self.number(bytes.length()).raw(bytes)
    }

    #[must_use]
    pub fn one_byte_reads(mut self, reads: u32) -> Self {
        self.bytes.push(ONE_BYTE_READS);
        self.number(u64::from(reads))
    }

    #[must_use]
    pub fn entry(mut self, name: &[u8], size: u32) -> Self {
        self.bytes.push(ENTRY);
        self.bytes.push(u8::try_from(name.len()).unwrap_or(u8::MAX));
        self.raw(name).number(u64::from(size))
    }

    #[must_use]
    pub fn fact(mut self, code: u8) -> Self {
        self.bytes.extend_from_slice(&[FACT, code]);
        self
    }

    #[must_use]
    pub fn quiet_limit(mut self) -> Self {
        self.bytes.push(QUIET_LIMIT);
        self
    }

    #[must_use]
    pub fn added_scan_time_spent(mut self) -> Self {
        self.bytes.push(ADDED_SCAN_TIME_SPENT);
        self
    }

    #[must_use]
    pub fn window_past_its_object(mut self) -> Self {
        self.bytes.push(WINDOW_PAST_ITS_OBJECT);
        self
    }

    #[must_use]
    pub fn many_entries(mut self, entries: u64) -> Self {
        self.bytes.push(MANY_ENTRIES);
        self.number(entries)
    }

    #[must_use]
    pub fn read_past_its_end(mut self) -> Self {
        self.bytes.push(READ_PAST_ITS_END);
        self
    }

    #[must_use]
    pub fn added_scan_time_spent_quietly(mut self) -> Self {
        self.bytes.push(ADDED_SCAN_TIME_SPENT_QUIETLY);
        self
    }

    #[must_use]
    pub fn scan_time_spent_while_the_walk_goes_on(mut self) -> Self {
        self.bytes.push(SCAN_TIME_SPENT_WHILE_THE_WALK_GOES_ON);
        self
    }

    #[must_use]
    pub fn failure_beside_a_scan_time_refusal(mut self, failure: u8) -> Self {
        self.bytes
            .extend_from_slice(&[FAILURE_BESIDE_A_SCAN_TIME_REFUSAL, failure]);
        self
    }

    #[must_use]
    pub fn failure_after_the_scan_time_is_spent(mut self, failure: u8) -> Self {
        self.bytes
            .extend_from_slice(&[FAILURE_AFTER_THE_SCAN_TIME_IS_SPENT, failure]);
        self
    }

    #[must_use]
    pub fn entry_after_the_scan_time_is_spent(mut self, size: u32) -> Self {
        self.bytes.push(ENTRY_AFTER_THE_SCAN_TIME_IS_SPENT);
        self.number(u64::from(size))
    }

    #[must_use]
    pub fn end(mut self) -> Self {
        self.bytes.push(END);
        self
    }

    #[must_use]
    pub fn raw(mut self, bytes: &[u8]) -> Self {
        self.bytes.extend_from_slice(bytes);
        self
    }

    #[must_use]
    pub fn finish(mut self) -> Vec<u8> {
        let length = u32::try_from(self.bytes.len()).unwrap_or(u32::MAX);
        if let Some(declared) = self.bytes.get_mut(4..8) {
            declared.copy_from_slice(&length.to_le_bytes());
        }
        self.bytes
    }

    fn number(mut self, value: u64) -> Self {
        let value = u32::try_from(value).unwrap_or(u32::MAX);
        self.bytes.extend_from_slice(&value.to_le_bytes());
        self
    }

    fn short(mut self, value: usize) -> Self {
        let value = u16::try_from(value).unwrap_or(u16::MAX);
        self.bytes.extend_from_slice(&value.to_le_bytes());
        self
    }
}

use debar_image::FoundBy;
use debar_matching::{SetupWork, WorkMeter};
use std::collections::VecDeque;
use std::rc::Rc;

use debar_platform::input::ObjectBytes;
use flate2::Crc;

use crate::accounts::{ContentOwed, DecodingEnd, ReadFrom, WhereItLies};
use crate::byte_store::released_unfinished;
use crate::charged_list::ChargedItems;
use crate::context::{EncryptedMembers, LARGEST_OBJECT_LEFT_UNSCANNED, ModuleContext};
use crate::facts::{Fact, LeftByASwitch, Unsupported};
use crate::limits::{Extent, Limit};
use crate::module::{
    IfItFails, ModuleError, ModuleOutput, ObjectWindow, Part, PartBytes, PartRole, PartSource,
    ReadAs, ToldByItsListing,
};
use crate::object::Object;
use crate::zip::catalogue::{Catalogue, Indexed};
use crate::zip::decoded::{Decoded, DecodedMember, Method, WhereItIsKept, decode};
use crate::zip::decoded_before_the_damage::{DecodedAhead, decoded_before_the_damage};
use crate::zip::encrypted_data::{EncryptedData, Opening};
use crate::zip::encrypted_members::Opened;
use crate::zip::headers::{
    BZIP2, DEFLATED, DEFLATED_64, DeclaredSizes, ENCRYPTED, ENCRYPTION_HEADER_LENGTH, LocalParse,
    Record, SizesTold, local_record_at,
};
use crate::zip::imploded::ImplodedShape;
use crate::zip::members_left_out::{ENCRYPTED_MEMBER, named_as_left_out};

const STORED: u16 = 0;
const IMPLODED: u16 = 6;
const LARGE_IMPLODE_WINDOW: u16 = 0x0002;
const IMPLODED_LITERAL_CODE: u16 = 0x0004;
const POSITION_INSIDE_ANOTHER: u64 = 0;

pub struct Members<'o> {
    object: Object<'o>,
    phase: Phase,
    pending: VecDeque<ModuleOutput<'o>>,
    damage: DamageOfItsMembers,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DamageOfItsMembers {
    IsNamed,
    IsNamedOfAFurtherReading(IfItFails),
}

impl DamageOfItsMembers {
    const fn is_of_a_further_reading(self) -> bool {
        matches!(self, Self::IsNamedOfAFurtherReading(_))
    }

    const fn is_named_where_data_ends_early(self) -> bool {
        matches!(self, Self::IsNamed)
    }

    fn is_named_where_decoding_fails(self, method: Method) -> bool {
        self != Self::IsNamedOfAFurtherReading(IfItFails::NothingIsNamed)
            || method != Method::Deflate
    }
}

enum Phase {
    Indexing(Box<Catalogue>),
    TheOneRecordAtTheStart,
    Extracting(Extraction),
    Finished,
}

struct Extraction {
    records: ChargedItems<Record>,
    previous: Option<Record>,
    unzipped: u64,
}

impl<'o> Members<'o> {
    pub fn new(object: Object<'o>, context: &ModuleContext) -> Self {
        let phase = if context.found_inside_another() {
            Phase::TheOneRecordAtTheStart
        } else {
            Phase::Indexing(Box::new(Catalogue::new(context.regenerated_reading())))
        };
        Self {
            object,
            phase,
            pending: VecDeque::new(),
            damage: DamageOfItsMembers::IsNamed,
        }
    }
}

impl<'o> PartSource<'o> for Members<'o> {
    fn next(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        loop {
            if let Some(output) = self.pending.pop_front() {
                return Ok(Some(output));
            }
            match &mut self.phase {
                Phase::Indexing(catalogue) => match catalogue.next(&self.object, context)? {
                    Indexed::Entry(entry) => return Ok(Some(ModuleOutput::Entry(entry))),
                    Indexed::Fact(fact) => return Ok(Some(ModuleOutput::Fact(fact))),
                    Indexed::ListedMember(member) => {
                        return Ok(Some(ModuleOutput::ListedMember(member)));
                    }
                    Indexed::Records(records) => {
                        self.phase = Phase::Extracting(Extraction {
                            records,
                            previous: None,
                            unzipped: 0,
                        });
                    }
                },
                Phase::TheOneRecordAtTheStart => {
                    self.phase = Phase::Finished;
                    let told = context.told_by_its_listing();
                    if let Some(ToldByItsListing {
                        read_as: ReadAs::DataAlone { flags, if_it_fails },
                        ..
                    }) = told
                    {
                        self.damage = DamageOfItsMembers::IsNamedOfAFurtherReading(if_it_fails);
                        let record = Record {
                            flags,
                            encrypted: flags & ENCRYPTED != 0,
                            ..Record::UNREAD
                        };
                        self.extract(record.read_as_told(told), context)?;
                        continue;
                    }
                    let sizes = told.map_or(SizesTold::Nowhere, |told| {
                        SizesTold::ByTheListingItIsReadBy(DeclaredSizes {
                            compressed: told.compressed_size,
                            real: told.real_size,
                        })
                    });
                    match local_record_at(&self.object, 0, sizes, POSITION_INSIDE_ANOTHER)? {
                        LocalParse::NoHeader => {}
                        LocalParse::HeaderCutShort => {
                            context.reached_silently(Limit::DamagedStructure);
                        }
                        LocalParse::Rejected { entry, because } => {
                            self.pending.push_back(ModuleOutput::Entry(entry));
                            self.pending.extend(
                                named_as_left_out(because, context).map(ModuleOutput::Fact),
                            );
                        }
                        LocalParse::Accepted { entry, record } => {
                            self.pending.push_back(ModuleOutput::Entry(entry));
                            self.extract(record.read_as_told(told), context)?;
                        }
                    }
                }
                Phase::Extracting(extraction) => {
                    let Some(record) = extraction.records.next() else {
                        self.phase = Phase::Finished;
                        continue;
                    };
                    if extraction
                        .previous
                        .is_some_and(|previous| previous.same_member_as(&record))
                    {
                        continue;
                    }
                    extraction.previous = Some(record);
                    let mut unzipped = extraction.unzipped;
                    unzipped = unzipped.saturating_add(self.extract(record, context)?);
                    if let Phase::Extracting(extraction) = &mut self.phase {
                        extraction.unzipped = unzipped;
                    }
                    if context.most_files().is_some_and(|most| unzipped >= most) {
                        context.reached(Limit::MostFiles);
                        self.phase = Phase::Finished;
                    }
                }
                Phase::Finished => return Ok(None),
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HowPacked {
    Stored,
    StoredYetGrows,
    By(Method),
}

impl HowPacked {
    pub fn methods(&self) -> &[Method] {
        match self {
            Self::Stored => &[Method::Stored],
            Self::StoredYetGrows => &[Method::Deflate, Method::Stored],
            Self::By(method) => std::slice::from_ref(method),
        }
    }
}

pub const fn how_packed(record: &Record) -> Option<HowPacked> {
    Some(match record.method {
        STORED if record.compressed_size >= record.real_size => HowPacked::Stored,
        STORED => HowPacked::StoredYetGrows,
        DEFLATED => HowPacked::By(Method::Deflate),
        DEFLATED_64 => HowPacked::By(Method::Deflate64),
        BZIP2 => HowPacked::By(Method::Bzip2),
        IMPLODED => HowPacked::By(Method::Implode {
            shape: ImplodedShape {
                large_window: record.flags & LARGE_IMPLODE_WINDOW != 0,
                literal_code: record.flags & IMPLODED_LITERAL_CODE != 0,
            },
            declared_size: record.real_size,
        }),
        _ => return None,
    })
}

pub struct Packed<'o> {
    as_it_lies: Object<'o>,
    deciphered: Option<(Rc<EncryptedData<'o>>, Opening)>,
}

impl<'o> Packed<'o> {
    const fn as_it_lies(data: Object<'o>) -> Self {
        Self {
            as_it_lies: data,
            deciphered: None,
        }
    }

    pub fn deciphered(
        data: Object<'o>,
        encrypted: &Rc<EncryptedData<'o>>,
        opening: Opening,
    ) -> Self {
        Self {
            as_it_lies: data,
            deciphered: Some((Rc::clone(encrypted), opening)),
        }
    }

    fn read(&self) -> Object<'o> {
        match &self.deciphered {
            None => self.as_it_lies.clone(),
            Some((encrypted, opening)) => encrypted.deciphered(*opening, self.as_it_lies.work()),
        }
    }

    pub fn read_again_and_metered_by(&self, work: WorkMeter) -> Object<'o> {
        match &self.deciphered {
            None => self.as_it_lies.clone().read_again_and_metered_by(work),
            Some((encrypted, opening)) => encrypted.deciphered(*opening, work),
        }
    }

    const fn bytes_ahead_of_it(&self) -> u64 {
        match self.deciphered {
            None => 0,
            Some(_) => ENCRYPTION_HEADER_LENGTH,
        }
    }
}

pub struct BrokeOff {
    method: Method,
    after: u64,
    extent: Extent,
}

#[derive(Default)]
pub struct Unpacked {
    pub files: u64,
    pub sums: Vec<u32>,
    pub broke_off: Option<BrokeOff>,
}

impl<'o> Members<'o> {
    fn extract(&mut self, record: Record, context: &mut ModuleContext) -> Result<u64, ModuleError> {
        let mut owed = Some(context.content_owed());
        let data = self
            .object
            .window(record.data_offset(), record.compressed_size)
            .filter(|_| record.compressed_size > 0 && record.end() <= self.object.length());
        if record.encrypted {
            if context.content_switches().encrypted_members == EncryptedMembers::PassedOver {
                self.passed_over(owed, context);
                return Ok(0);
            }
            let opened = match &data {
                Some(data) => self.opened_by_a_password(&record, data, context)?,
                None => Opened::BY_NO_PASSWORD,
            };
            if opened.is_proven {
                if let Some(owed) = owed.take() {
                    owed.settled_by_the_scan();
                }
            } else if names_are_wanted(context)
                && let Some(owed) = owed.take()
            {
                self.pending.push_back(owed.named_by(ENCRYPTED_MEMBER));
            }
            if let Some(files) = opened.files_by_the_format_s_own_check {
                if let Some(owed) = owed.take() {
                    owed.settled_by_the_scan();
                }
                return Ok(files);
            }
        }
        let Some(data) = data else {
            if let Some(owed) = owed {
                owed.was_never_of_this_format("a ZIP entry said to hold no data");
            }
            return Ok(0);
        };
        let Some(how) = how_packed(&record) else {
            if names_are_wanted(context) {
                let unread = Fact::Unsupported(Unsupported::CompressionMethod);
                self.pending.push_back(match owed {
                    Some(owed) => owed.named_by(unread),
                    None => ModuleOutput::Fact(unread),
                });
            }
            return Ok(0);
        };
        let packed = Packed::as_it_lies(data);
        let unpacked = self.unpacked(&record, how, &packed, owed, context)?;
        if let Some(broke_off) = unpacked.broke_off {
            self.what_it_held_before_its_damage(&record, &broke_off, &packed, context)?;
        }
        Ok(unpacked.files)
    }

    pub(super) const fn archive(&self) -> &Object<'o> {
        &self.object
    }

    fn passed_over(&mut self, owed: Option<ContentOwed>, context: &ModuleContext) {
        let Some(owed) = owed else {
            return;
        };
        if !names_are_wanted(context) {
            owed.settled_by_the_scan();
        } else if context.archive_passwords().is_some() {
            owed.settled_by_the_scan();
            self.pending.push_back(ModuleOutput::SwitchedOff(
                LeftByASwitch::EncryptedArchiveMember,
            ));
        } else {
            self.pending.push_back(owed.named_by(ENCRYPTED_MEMBER));
        }
    }

    pub(super) fn unpacked(
        &mut self,
        record: &Record,
        how: HowPacked,
        packed: &Packed<'o>,
        owed: Option<ContentOwed>,
        context: &mut ModuleContext,
    ) -> Result<Unpacked, ModuleError> {
        let mut unpacked = Unpacked::default();
        match how {
            HowPacked::Stored => {
                self.stored(record, packed, owed, &mut unpacked, context)?;
                unpacked.files = 1;
            }
            HowPacked::StoredYetGrows => {
                if self.decoded(
                    Method::Deflate,
                    record,
                    packed,
                    owed,
                    &mut unpacked,
                    context,
                )? && !self.damage.is_of_a_further_reading()
                {
                    self.stored(record, packed, None, &mut unpacked, context)?;
                }
                unpacked.files = 2;
            }
            HowPacked::By(method) => {
                unpacked.files = u64::from(self.decoded(
                    method,
                    record,
                    packed,
                    owed,
                    &mut unpacked,
                    context,
                )?);
            }
        }
        Ok(unpacked)
    }

    fn stored(
        &mut self,
        record: &Record,
        packed: &Packed<'o>,
        owed: Option<ContentOwed>,
        unpacked: &mut Unpacked,
        context: &mut ModuleContext,
    ) -> Result<(), ModuleError> {
        if packed.deciphered.is_some() {
            self.decoded(Method::Stored, record, packed, owed, unpacked, context)?;
        } else {
            self.member(
                PartBytes::Window {
                    offset: record.data_offset(),
                    length: record.compressed_size,
                },
                record,
                owed,
            );
        }
        Ok(())
    }

    fn decoded(
        &mut self,
        method: Method,
        record: &Record,
        packed: &Packed<'o>,
        owed: Option<ContentOwed>,
        unpacked: &mut Unpacked,
        context: &mut ModuleContext,
    ) -> Result<bool, ModuleError> {
        let data = packed.read();
        data.work()
            .charge_setup_within_the_budget(SetupWork::CompressedMember)?;
        let mut production = context.produce()?;
        let mut sum = packed.deciphered.as_ref().map(|_| Crc::new());
        let DecodedMember {
            decoded,
            extent,
            read,
        } = decode(
            method,
            &data,
            context.largest_file(),
            WhereItIsKept {
                production: production.as_mut(),
                most_written: context.most_written_before_admission(),
                summed_in: sum.as_mut(),
            },
        )?;
        let mut ended = DecodingEnd::WhereTheFormatEndsIt;
        let length = match decoded {
            Decoded::Failed { length } => {
                released_unfinished(production);
                if !record.encrypted
                    && let Some(owed) = owed
                {
                    if self.damage.is_named_where_decoding_fails(method) {
                        context
                            .left_out_under(Limit::DamagedStructure)
                            .settles(owed);
                    } else {
                        owed.was_never_of_this_format("data read as another listing tells of it");
                    }
                }
                unpacked.broke_off = Some(BrokeOff {
                    method,
                    after: length,
                    extent,
                });
                return Ok(false);
            }
            Decoded::CutShort { length } => {
                let decoded = match extent {
                    Extent::Whole => length,
                    Extent::Cut {
                        dropped_bytes_end_at,
                    } => dropped_bytes_end_at,
                };
                if decoded != record.real_size {
                    ended = DecodingEnd::BeforeIt;
                    if self.damage.is_named_where_data_ends_early() {
                        name_the_damage_of(record, context);
                    }
                }
                length
            }
            Decoded::Whole { length } => length,
        };
        unpacked.sums.extend(sum.map(|sum| sum.sum()));
        if matches!(extent, Extent::Cut { .. }) {
            context.reached_silently(Limit::LargestFile);
        }
        match context.admit_a_part(length) {
            Ok(()) => {
                let from = read_from(record, packed.bytes_ahead_of_it(), read, context);
                let kept = production.finished();
                self.member(PartBytes::Decoded { kept, from, ended }, record, owed);
            }
            Err(limit) => {
                if let Some(owed) = owed {
                    context.left_out_under(limit).settles(owed);
                }
            }
        }
        Ok(true)
    }

    pub(super) fn what_it_held_before_its_damage(
        &mut self,
        record: &Record,
        broke_off: &BrokeOff,
        packed: &Packed<'o>,
        context: &mut ModuleContext,
    ) -> Result<(), ModuleError> {
        let its_data_is_compressed =
            record.method != STORED && (!record.encrypted || packed.deciphered.is_some());
        if broke_off.after > LARGEST_OBJECT_LEFT_UNSCANNED && its_data_is_compressed {
            if let Some(DecodedAhead { decoded, read }) =
                decoded_before_the_damage(broke_off.method, packed, context)?
            {
                let bytes = PartBytes::Decoded {
                    kept: decoded,
                    from: read_from(record, packed.bytes_ahead_of_it(), read, context),
                    ended: DecodingEnd::BeforeIt,
                };
                self.beyond_the_reference(bytes);
            }
        } else if matches!(broke_off.extent, Extent::Cut { .. }) {
            context.reached_silently(Limit::LargestFile);
        }
        Ok(())
    }

    pub(super) fn beyond_the_reference(&mut self, bytes: PartBytes<'o>) {
        self.pending
            .push_back(ModuleOutput::Part(child(bytes, FoundBy::DebarAlone)));
    }

    fn member(&mut self, bytes: PartBytes<'o>, record: &Record, owed: Option<ContentOwed>) {
        let part = child(bytes, FoundBy::TheReference);
        self.pending.push_back(match owed {
            Some(owed) => owed.handed_on_as(part),
            None => ModuleOutput::Part(part),
        });
        self.pending.push_back(ModuleOutput::MemberHandedOnFrom {
            starts_at: record.offset,
        });
    }
}

const fn names_are_wanted(context: &ModuleContext) -> bool {
    context.records_wanted() || context.facts_wanted()
}

pub fn read_from(
    record: &Record,
    bytes_ahead_of_it: u64,
    read: u64,
    context: &ModuleContext,
) -> ReadFrom {
    let mut lies = WhereItLies::noted_in(context.accounts());
    lies.read_on_from(ObjectWindow {
        offset: record.data_offset().saturating_sub(bytes_ahead_of_it),
        length: read.saturating_add(bytes_ahead_of_it),
    });
    ReadFrom::TheObject(Box::new(lies))
}

const fn child(bytes: PartBytes<'_>, found_by: FoundBy) -> Part<'_> {
    Part {
        bytes,
        role: PartRole::Child {
            kind: None,
            found_by,
        },
    }
}

impl Record {
    const fn read_as_told(mut self, told: Option<ToldByItsListing>) -> Self {
        if let Some(told) = told {
            self.compressed_size = told.compressed_size;
            self.real_size = told.real_size;
            self.method = told.method;
        }
        self
    }
}

fn name_the_damage_of(record: &Record, context: &mut ModuleContext) {
    if !record.encrypted {
        context.reached_silently(Limit::DamagedStructure);
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;

    use debar_image::{FoundBy, ObjectKind};
    use debar_matching::WorkMeter;

    use super::Members;
    use crate::byte_store::{ByteStore, ProducedInMemory, Production, StoreError};
    use crate::context::{
        ContextOfTheObject, ModuleContext, ScannedFor, UnprovedExtraContent, WorkBeyondTheReference,
    };
    use crate::held_bytes::ProducedBytesHeld;
    use crate::limits::Room;
    use crate::module::{ModuleOutput, Part, PartRole, PartSource as _};
    use crate::object::Object;
    use crate::zip::headers::LOCAL_HEADER_MAGIC;

    const DEFLATED: u16 = 8;
    const BLOCK_OF_NO_KIND: u8 = 0b111;
    const DECODED_BYTES: usize = 300_000;

    struct InMemory;

    impl ByteStore for InMemory {
        fn produce(&self) -> Result<Box<dyn Production>, StoreError> {
            Ok(Box::new(ProducedInMemory::default()))
        }

        fn memory_it_can_give_back(&self) -> u64 {
            0
        }

        fn give_back_memory(&self, _bytes: u64) {}
    }

    struct ExtraWork(WorkMeter);

    impl WorkBeyondTheReference for ExtraWork {
        fn meter(&self) -> WorkMeter {
            self.0.clone()
        }
    }

    fn one_member_damaged_after_its_first_block() -> Vec<u8> {
        let mut encoder =
            flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(&vec![b'a'; DECODED_BYTES]).unwrap();
        encoder.flush().unwrap();
        let data = [&encoder.get_ref()[..], &[BLOCK_OF_NO_KIND]].concat();
        let sizes = [data.len(), DECODED_BYTES].map(|size| u32::try_from(size).unwrap());
        [
            &LOCAL_HEADER_MAGIC[..],
            &[20, 0, 0, 0],
            &DEFLATED.to_le_bytes(),
            &[0; 8],
            &sizes[0].to_le_bytes(),
            &sizes[1].to_le_bytes(),
            &[1, 0, 0, 0, b'm'],
            &data,
        ]
        .concat()
    }

    fn found_and_work_spent(scanned_for: ScannedFor) -> (Vec<FoundBy>, u64, u64) {
        let (work, extra_work) = (WorkMeter::unlimited(), ExtraWork(WorkMeter::unlimited()));
        let held = ProducedBytesHeld::default();
        let mut context = ModuleContext::new(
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
                deepest_rtf_object_data: crate::DEFAULT_DEEPEST_RTF_OBJECT_DATA,
                largest_decoder_history: 0,
                found_inside_another: true,
                facts_wanted: false,
                records_wanted: false,
                current_kind: ObjectKind::Zip,
                text_normalised_in_pieces_of: None,
            },
            None,
            work.clone(),
            &held,
            &crate::DecoderHistoryHeld::default(),
            &crate::BoundedMemory::default(),
        )
        .keeping_produced_bytes_in(&InMemory)
        .keeping_bytes_beyond_the_reference_in(&InMemory)
        .metering_work_beyond_the_reference_by(&extra_work)
        .scanned_for(scanned_for);
        let archive = Object::held(one_member_damaged_after_its_first_block(), work.clone());
        let mut members = Members::new(archive, &context);
        let mut found = Vec::new();
        while let Some(output) = members.next(&mut context).unwrap() {
            if let ModuleOutput::Part(Part {
                role: PartRole::Child { found_by, .. },
                ..
            }) = output
            {
                found.push(found_by);
            }
        }
        (found, work.spent(), extra_work.0.spent())
    }

    #[test]
    fn what_a_damaged_member_held_is_debars_find_and_costs_the_scans_own_work_nothing() {
        let (found, spent, extra_spent) = found_and_work_spent(ScannedFor::NativeMode);
        let (found_for_a_report, spent_for_a_report, extra_spent_for_a_report) =
            found_and_work_spent(ScannedFor::AComparisonReport(UnprovedExtraContent::LeftOut));

        assert_eq!(found, [FoundBy::DebarAlone]);
        assert_eq!(found_for_a_report, []);
        assert_eq!(spent, spent_for_a_report);
        assert_eq!(extra_spent_for_a_report, 0);
        assert!(
            extra_spent >= spent / 2,
            "{extra_spent} units to decode again what took {spent}"
        );
    }
}

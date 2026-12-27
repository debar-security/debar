use debar_image::FoundBy;
use debar_matching::SetupWork;
use std::collections::VecDeque;

use debar_platform::input::ObjectBytes;

use crate::accounts::{ContentOwed, DecodingEnd, ReadFrom, WhereItLies, everything_in};
use crate::byte_store::released_unfinished;
use crate::charged_list::ChargedItems;
use crate::context::{LARGEST_OBJECT_LEFT_UNSCANNED, ModuleContext};
use crate::facts::{Fact, Unsupported};
use crate::limits::{Extent, Limit};
use crate::module::{
    IfItFails, ModuleError, ModuleOutput, ObjectWindow, Part, PartBytes, PartRole, PartSource,
    ReadAs, ToldByItsListing,
};
use crate::object::Object;
use crate::zip::catalogue::{Catalogue, Indexed};
use crate::zip::decoded::{Decoded, DecodedMember, Method, decode};
use crate::zip::decoded_before_the_damage::{DecodedAhead, decoded_before_the_damage};
use crate::zip::headers::{
    BZIP2, DEFLATED, DEFLATED_64, DeclaredSizes, ENCRYPTED, ItsStartHeld, LocalParse, Record,
    STORED, SizesTold, local_record_at, no_program_reads, reads_as_a_local_header,
};
use crate::zip::imploded::ImplodedShape;
use crate::zip::members_left_out::{ENCRYPTED_MEMBER, named_as_left_out};
use crate::zip::passed_over::is_passed_over_and_tells_of_no_member;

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
    OfAFindIsNamed,
    IsNamedOfAFurtherReading(IfItFails),
}

impl DamageOfItsMembers {
    const fn is_of_a_further_reading(self) -> bool {
        matches!(self, Self::IsNamedOfAFurtherReading(_))
    }

    const fn is_named_where_data_ends_early(self) -> bool {
        matches!(self, Self::IsNamed | Self::OfAFindIsNamed)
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
                            if told.is_none()
                                && context.content_the_reference_passes_over_is_scanned()
                            {
                                self.damage = DamageOfItsMembers::OfAFindIsNamed;
                                if self.no_program_reads_it(context)? {
                                    if let Some(accounts) = context.accounts() {
                                        accounts.scanned_window(everything_in(&self.object));
                                    }
                                    continue;
                                }
                            }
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

impl<'o> Members<'o> {
    fn extract(&mut self, record: Record, context: &mut ModuleContext) -> Result<u64, ModuleError> {
        let records_wanted = context.records_wanted() || context.facts_wanted();
        let mut owed = Some(context.content_owed());
        if record.encrypted
            && records_wanted
            && let Some(owed) = owed.take()
        {
            self.pending.push_back(owed.named_by(ENCRYPTED_MEMBER));
        }
        let data = self
            .object
            .window(record.data_offset(), record.compressed_size)
            .filter(|_| record.compressed_size > 0 && record.end() <= self.object.length());
        let Some(data) = data else {
            if let Some(owed) = owed {
                owed.was_never_of_this_format("a ZIP entry said to hold no data");
            }
            return Ok(0);
        };
        let method = match record.method {
            STORED if record.compressed_size >= record.real_size => {
                self.stored(&record, owed);
                return Ok(1);
            }
            STORED => {
                let decodes = self.decoded(Method::Deflate, &record, &data, owed, context)?;
                if decodes && !self.damage.is_of_a_further_reading() {
                    self.stored(&record, None);
                } else if self.is_read_as_it_is_stored(&record) {
                    self.pending.push_back(ModuleOutput::Part(child(
                        PartBytes::Window {
                            offset: record.data_offset(),
                            length: record.compressed_size,
                        },
                        FoundBy::DebarAlone,
                    )));
                }
                return Ok(2);
            }
            DEFLATED => Method::Deflate,
            DEFLATED_64 => Method::Deflate64,
            BZIP2 => Method::Bzip2,
            IMPLODED => Method::Implode {
                shape: ImplodedShape {
                    large_window: record.flags & LARGE_IMPLODE_WINDOW != 0,
                    literal_code: record.flags & IMPLODED_LITERAL_CODE != 0,
                },
                declared_size: record.real_size,
            },
            _ => {
                if records_wanted {
                    let unread = Fact::Unsupported(Unsupported::CompressionMethod);
                    self.pending.push_back(match owed {
                        Some(owed) => owed.named_by(unread),
                        None => ModuleOutput::Fact(unread),
                    });
                }
                return Ok(0);
            }
        };
        Ok(u64::from(
            self.decoded(method, &record, &data, owed, context)?,
        ))
    }

    fn no_program_reads_it(&self, context: &ModuleContext) -> Result<bool, ModuleError> {
        let object = self.object.clone();
        let object = match context.work_beyond_the_reference() {
            Some(work) => object.read_again_and_metered_by(work),
            None => object,
        };
        let start = ItsStartHeld::read_from(&object)?;
        Ok(!reads_as_a_local_header(&start)
            && (no_program_reads(&start) || is_passed_over_and_tells_of_no_member(&object, 0)?))
    }

    fn is_read_as_it_is_stored(&self, record: &Record) -> bool {
        self.damage == DamageOfItsMembers::OfAFindIsNamed
            && record.method == STORED
            && !record.encrypted
    }

    fn stored(&mut self, record: &Record, owed: Option<ContentOwed>) {
        self.member(
            PartBytes::Window {
                offset: record.data_offset(),
                length: record.compressed_size,
            },
            record,
            owed,
        );
    }

    fn decoded(
        &mut self,
        method: Method,
        record: &Record,
        data: &Object<'o>,
        owed: Option<ContentOwed>,
        context: &mut ModuleContext,
    ) -> Result<bool, ModuleError> {
        data.work()
            .charge_setup_within_the_budget(SetupWork::CompressedMember)?;
        let mut production = context.produce()?;
        let DecodedMember {
            decoded,
            extent,
            read,
        } = decode(
            method,
            data,
            context.largest_file(),
            production.as_mut(),
            context.most_written_before_admission(),
        )?;
        let mut ended = DecodingEnd::WhereTheFormatEndsIt;
        let length = match decoded {
            Decoded::Failed { length } => {
                released_unfinished(production);
                if !record.encrypted
                    && let Some(owed) = owed
                {
                    if self.damage.is_named_where_decoding_fails(method)
                        && !self.is_read_as_it_is_stored(record)
                    {
                        context
                            .left_out_under(Limit::DamagedStructure)
                            .settles(owed);
                    } else {
                        owed.was_never_of_this_format("data read as another listing tells of it");
                    }
                }
                let worth_scanning =
                    length > LARGEST_OBJECT_LEFT_UNSCANNED && record.says_its_data_is_compressed();
                if worth_scanning {
                    if let Some(DecodedAhead { decoded, read }) =
                        decoded_before_the_damage(method, data, context)?
                    {
                        self.pending.push_back(ModuleOutput::Part(child(
                            PartBytes::Decoded {
                                kept: decoded,
                                from: read_from(record, read, context),
                                ended: DecodingEnd::BeforeIt,
                            },
                            FoundBy::DebarAlone,
                        )));
                    }
                } else if matches!(extent, Extent::Cut { .. }) {
                    context.reached_silently(Limit::LargestFile);
                }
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
        if matches!(extent, Extent::Cut { .. }) {
            context.reached_silently(Limit::LargestFile);
        }
        match context.admit_a_part(length) {
            Ok(()) => {
                let from = read_from(record, read, context);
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

fn read_from(record: &Record, read: u64, context: &ModuleContext) -> ReadFrom {
    let mut lies = WhereItLies::noted_in(context.accounts());
    lies.read_on_from(ObjectWindow {
        offset: record.data_offset(),
        length: read,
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

    const fn says_its_data_is_compressed(&self) -> bool {
        self.method != STORED && !self.encrypted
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

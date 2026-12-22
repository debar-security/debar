use debar_image::FoundBy;
use debar_matching::SetupWork;
use std::collections::VecDeque;

use debar_platform::input::ObjectBytes;

use crate::charged_list::ChargedItems;
use crate::context::{LARGEST_OBJECT_LEFT_UNSCANNED, ModuleContext};
use crate::facts::{Fact, Unsupported};
use crate::limits::{Extent, Limit};
use crate::module::{ModuleError, ModuleOutput, Part, PartBytes, PartRole, PartSource};
use crate::object::Object;
use crate::zip::catalogue::{Catalogue, Indexed};
use crate::zip::decoded::{Decoded, Method, decode};
use crate::zip::decoded_before_the_damage::decoded_before_the_damage;
use crate::zip::headers::{LocalParse, Record, local_record_at};
use crate::zip::imploded::ImplodedShape;
use crate::zip::members_left_out::{ENCRYPTED_MEMBER, named_as_left_out};

const STORED: u16 = 0;
const IMPLODED: u16 = 6;
const DEFLATED: u16 = 8;
const DEFLATED_64: u16 = 9;
const BZIP2: u16 = 12;
const LARGE_IMPLODE_WINDOW: u16 = 0x0002;
const IMPLODED_LITERAL_CODE: u16 = 0x0004;
const POSITION_INSIDE_ANOTHER: u64 = 0;

pub struct Members<'o> {
    object: Object<'o>,
    phase: Phase,
    pending: VecDeque<ModuleOutput<'o>>,
}

enum Phase {
    Indexing(Catalogue),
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
            Phase::Indexing(Catalogue::new(context.regenerated_reading()))
        };
        Self {
            object,
            phase,
            pending: VecDeque::new(),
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
                    match local_record_at(&self.object, 0, None, POSITION_INSIDE_ANOTHER)? {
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
                            self.extract(record, context)?;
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
        if record.encrypted && records_wanted {
            self.pending.push_back(ModuleOutput::Fact(ENCRYPTED_MEMBER));
        }
        if record.compressed_size == 0 || record.end() > self.object.length() {
            return Ok(0);
        }
        let Some(data) = self
            .object
            .window(record.data_offset(), record.compressed_size)
        else {
            return Ok(0);
        };
        let method = match record.method {
            STORED if record.compressed_size >= record.real_size => {
                self.stored(&record);
                return Ok(1);
            }
            STORED => {
                if self.decoded(Method::Deflate, &record, &data, context)? {
                    self.stored(&record);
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
                    self.pending.push_back(ModuleOutput::Fact(Fact::Unsupported(
                        Unsupported::CompressionMethod,
                    )));
                }
                return Ok(0);
            }
        };
        Ok(u64::from(self.decoded(method, &record, &data, context)?))
    }

    fn stored(&mut self, record: &Record) {
        self.member(
            PartBytes::Window {
                offset: record.data_offset(),
                length: record.compressed_size,
            },
            record,
        );
    }

    fn decoded(
        &mut self,
        method: Method,
        record: &Record,
        data: &Object<'o>,
        context: &mut ModuleContext,
    ) -> Result<bool, ModuleError> {
        data.work()
            .charge_setup_within_the_budget(SetupWork::CompressedMember)?;
        let mut production = context.produce()?;
        let (decoded, extent) = decode(
            method,
            data,
            context.largest_file(),
            production.as_mut(),
            context.most_written_before_admission(),
        )?;
        let length = match decoded {
            Decoded::Failed { length } => {
                drop(production);
                name_the_damage_of(record, context);
                let worth_scanning = length > LARGEST_OBJECT_LEFT_UNSCANNED;
                if worth_scanning
                    && record.says_its_data_is_compressed()
                    && let Some(decoded) = decoded_before_the_damage(method, data, context)?
                {
                    self.pending
                        .push_back(child(PartBytes::Kept(decoded), FoundBy::DebarAlone));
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
                    name_the_damage_of(record, context);
                }
                length
            }
            Decoded::Whole { length } => length,
        };
        if matches!(extent, Extent::Cut { .. }) {
            context.reached_silently(Limit::LargestFile);
        }
        if context.admit_a_part(length).is_ok() {
            self.member(PartBytes::Kept(production.finished()), record);
        }
        Ok(true)
    }

    fn member(&mut self, bytes: PartBytes<'o>, record: &Record) {
        self.pending.push_back(child(bytes, FoundBy::TheReference));
        self.pending.push_back(ModuleOutput::MemberHandedOnFrom {
            starts_at: record.offset,
        });
    }
}

const fn child(bytes: PartBytes<'_>, found_by: FoundBy) -> ModuleOutput<'_> {
    ModuleOutput::Part(Part {
        bytes,
        role: PartRole::Child {
            kind: None,
            found_by,
        },
    })
}

impl Record {
    const fn says_its_data_is_compressed(&self) -> bool {
        self.method != STORED && !self.encrypted
    }
}

fn name_the_damage_of(record: &Record, context: &mut ModuleContext) {
    if !record.encrypted {
        context.reached_silently(Limit::DamagedStructure);
    }
}

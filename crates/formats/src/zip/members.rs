use debar_image::FoundBy;
use debar_matching::SetupWork;
use std::collections::VecDeque;

use debar_platform::input::ObjectBytes;

use crate::accounting::{
    Container, Covered, HoldsNothing, Named, Settled, StructureBeside, Visited,
};
use crate::charged_list::{ChargedItems, ChargedList};
use crate::context::ModuleContext;
use crate::facts::{Fact, Unsupported};
use crate::limits::{Extent, Limit};
use crate::module::{ModuleError, ModuleOutput, ObjectWindow, Part, PartBytes, PartRole};
use crate::object::Object;
use crate::zip::archive_structure::{archive_end, data_descriptor_of};
use crate::zip::catalogue::{Catalogue, Indexed};
use crate::zip::decoded::{Decoded, DecodedMember, Method, decode};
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
    settled_last: Option<Record>,
    unzipped: u64,
}

enum Phase {
    Indexing(Catalogue),
    TheOneRecordAtTheStart,
    TheOneRecord(Record),
    Extracting(ChargedItems<Record>),
    Finished,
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
            settled_last: None,
            unzipped: 0,
        }
    }
}

impl<'o> Container<'o> for Members<'o> {
    type Entry = Record;

    fn next_entry(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Visited<'o, Record>, ModuleError> {
        loop {
            if let Some(output) = self.pending.pop_front() {
                return Ok(Visited::Output(output));
            }
            match &mut self.phase {
                Phase::Indexing(catalogue) => match catalogue.next(&self.object, context)? {
                    Indexed::Entry(entry) => {
                        return Ok(Visited::Output(ModuleOutput::Entry(entry)));
                    }
                    Indexed::Fact(fact) => return Ok(Visited::Output(ModuleOutput::Fact(fact))),
                    Indexed::Structure(window) => return Ok(Visited::Structure(window)),
                    Indexed::Records(records) => self.phase = Phase::Extracting(records),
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
                            self.phase = Phase::TheOneRecord(record);
                        }
                    }
                }
                Phase::TheOneRecord(record) => {
                    let record = *record;
                    self.phase = Phase::Finished;
                    return Ok(Visited::Entry(record));
                }
                Phase::Extracting(records) => match records.next() {
                    Some(record) => return Ok(Visited::Entry(record)),
                    None => self.phase = Phase::Finished,
                },
                Phase::Finished => return Ok(Visited::Ended),
            }
        }
    }

    fn settled(
        &mut self,
        record: Record,
        context: &mut ModuleContext,
    ) -> Result<Settled<'o>, ModuleError> {
        if self
            .settled_last
            .is_some_and(|last| last.same_member_as(&record))
        {
            return Ok(Settled::holds_nothing(HoldsNothing::SettledBefore));
        }
        self.settled_last = Some(record);
        let settled = self.member_settled(&record, context)?;
        if context
            .most_files()
            .is_some_and(|most| self.unzipped >= most)
            && !matches!(self.phase, Phase::Finished)
        {
            context.reached(Limit::MostFiles);
            self.phase = Phase::Finished;
        }
        Ok(settled.beside(StructureBeside {
            before: Some(ObjectWindow {
                offset: record.offset,
                length: record.header_length,
            }),
            after: data_descriptor_of(&self.object, &record)?,
        }))
    }

    fn bytes_in_use(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<ChargedList<ObjectWindow>, ModuleError> {
        let length = archive_end(&self.object)?.unwrap_or(self.object.length());
        Ok(ChargedList::of_one(
            ObjectWindow { offset: 0, length },
            context.regenerated_reading(),
        ))
    }
}

impl<'o> Members<'o> {
    fn member_settled(
        &mut self,
        record: &Record,
        context: &mut ModuleContext,
    ) -> Result<Settled<'o>, ModuleError> {
        if record.compressed_size == 0 {
            let nothing = Settled::holds_nothing(HoldsNothing::StoresNoBytes);
            return Ok(if record.encrypted {
                nothing.and_named(Named::as_fact(ENCRYPTED_MEMBER, context))
            } else {
                nothing
            });
        }
        let whole = ObjectWindow {
            offset: record.data_offset(),
            length: record.compressed_size,
        };
        let Some(data) = self.object.window(whole.offset, whole.length) else {
            return Ok(Settled::named(
                Named::under(Limit::DamagedStructure, context),
                Covered::One(whole),
            ));
        };
        let settled = match record.method {
            STORED if record.compressed_size >= record.real_size => {
                self.unzipped = self.unzipped.saturating_add(1);
                Settled::handed_on(stored(whole), Covered::One(whole))
            }
            STORED => {
                let decoded = self.decoded(Method::Deflate, record, &data, context)?;
                self.unzipped = self.unzipped.saturating_add(1);
                decoded.and_handed_on(stored(whole))
            }
            DEFLATED => self.decoded(Method::Deflate, record, &data, context)?,
            DEFLATED_64 => self.decoded(Method::Deflate64, record, &data, context)?,
            BZIP2 => self.decoded(Method::Bzip2, record, &data, context)?,
            IMPLODED => {
                let imploded = Method::Implode {
                    shape: ImplodedShape {
                        large_window: record.flags & LARGE_IMPLODE_WINDOW != 0,
                        literal_code: record.flags & IMPLODED_LITERAL_CODE != 0,
                    },
                    declared_size: record.real_size,
                };
                self.decoded(imploded, record, &data, context)?
            }
            _ => Settled::named(
                Named::as_fact(Fact::Unsupported(Unsupported::CompressionMethod), context),
                Covered::One(whole),
            ),
        };
        Ok(if record.encrypted {
            settled.after(Named::as_fact(ENCRYPTED_MEMBER, context))
        } else {
            settled
        })
    }

    fn decoded(
        &mut self,
        method: Method,
        record: &Record,
        data: &Object<'o>,
        context: &mut ModuleContext,
    ) -> Result<Settled<'o>, ModuleError> {
        data.work()
            .charge_setup_within_the_budget(SetupWork::CompressedMember)?;
        let mut production = context.produce()?;
        let DecodedMember {
            decoded,
            extent,
            consumed,
        } = decode(
            method,
            data,
            context.largest_file(),
            production.as_mut(),
            context.most_written_before_admission(),
        )?;
        let read_from = Covered::One(ObjectWindow {
            offset: record.data_offset(),
            length: if record.encrypted {
                record.compressed_size
            } else {
                consumed
            },
        });
        let cut =
            matches!(extent, Extent::Cut { .. }).then(|| Named::under(Limit::LargestFile, context));
        let (length, damage) = match decoded {
            Decoded::Failed => {
                return Ok(Settled::named(damage_of(record, context), read_from));
            }
            Decoded::CutShort { length } => (length, Some(damage_of(record, context))),
            Decoded::Whole { length } => (length, None),
        };
        self.unzipped = self.unzipped.saturating_add(1);
        let settled = match context.admit_a_part(length) {
            Ok(()) if cut.is_some() || damage.is_some() || record.encrypted => {
                Settled::handed_on(member(PartBytes::Kept(production.finished())), read_from)
            }
            Ok(()) => Settled::handed_on(member(PartBytes::Kept(production.finished())), read_from)
                .against_its_declared_size(record.real_size, length, context),
            Err(limit) => Settled::named(Named::by_the_context(limit), read_from),
        };
        Ok([cut, damage]
            .into_iter()
            .flatten()
            .fold(settled, Settled::and_named))
    }
}

fn stored<'o>(window: ObjectWindow) -> Part<'o> {
    member(PartBytes::Window {
        offset: window.offset,
        length: window.length,
    })
}

const fn member(bytes: PartBytes<'_>) -> Part<'_> {
    Part {
        bytes,
        role: PartRole::Child {
            kind: None,
            found_by: FoundBy::TheReference,
        },
    }
}

fn damage_of(record: &Record, context: &mut ModuleContext) -> Named {
    if record.encrypted {
        Named::as_fact(ENCRYPTED_MEMBER, context)
    } else {
        Named::under(Limit::DamagedStructure, context)
    }
}

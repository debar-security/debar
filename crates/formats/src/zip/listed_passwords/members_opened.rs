use std::collections::{BTreeSet, VecDeque};
use std::ops::Range;
use std::rc::Rc;

use debar_image::FoundBy;
use debar_matching::{ByteWork, WorkMeter};
use debar_platform::input::InputError;

use crate::accounts::{DecodingEnd, ReadFrom, WhereItLies};
use crate::beyond_the_reference::contained_beyond_the_reference;
use crate::charged_list::ChargedList;
use crate::context::{ItsMember, LARGEST_OBJECT_LEFT_UNSCANNED, ModuleContext};
use crate::limits::{Extent, Limit};
use crate::module::{
    ModuleError, ObjectWindow, Part, PartBytes, PartRole, ReadAs, ToldByItsListing,
};
use crate::object::Object;
use crate::zip::catalogue::{Catalogue, Indexed};
use crate::zip::decoded::{Decoded, Method};
use crate::zip::decoded_before_the_damage::{DecodedAhead, decoded_before_the_damage};
use crate::zip::headers::{DeclaredSizes, LocalParse, Record, SizesTold, local_record_at};
use crate::zip::listed_passwords::PasswordsTried;
use crate::zip::listed_passwords::content_given::ContentGiven;
use crate::zip::listed_passwords::encrypted_data::{EncryptedData, HeaderEnd};
use crate::zip::listed_passwords::plain_form;
use crate::zip::listed_passwords::readings::{HowPacked, ReadOneWay, Statement, ToldOfOneReading};

const POSITION_INSIDE_ANOTHER: u64 = 0;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct OpenedMember {
    pub read: ReadOneWay,
    pub check: u32,
    pub length: u64,
}

pub struct MembersOpened<'o> {
    object: Object<'o>,
    is_a_whole_archive: bool,
    phase: Phase<'o>,
    opened: ChargedList<OpenedMember>,
}

enum Phase<'o> {
    Listing(Box<Catalogue>),
    TheOneRecordAtTheStart,
    Reading {
        statements: ChargedList<Statement>,
        next: usize,
        working: Option<Box<OneReading<'o>>>,
    },
    Finished,
}

struct OneReading<'o> {
    read: ReadOneWay,
    encrypted: EncryptedData<'o>,
    ends: Rc<[HeaderEnd]>,
    told: ToldOfOneReading,
    not_met_yet: BTreeSet<u32>,
    chosen: Vec<usize>,
    as_chosen: VecDeque<Trial>,
    others: Option<Others>,
    broke_off: Option<(Method, usize)>,
}

#[derive(Clone, Copy)]
struct Trial {
    password: usize,
    way: usize,
}

struct Others {
    last_bytes: BTreeSet<u8>,
    next: Trial,
}

impl<'o> MembersOpened<'o> {
    pub fn of(object: Object<'o>, context: &ModuleContext) -> Self {
        let is_a_whole_archive = !context.found_inside_another();
        let memory = context.regenerated_reading();
        Self {
            object,
            is_a_whole_archive,
            phase: if is_a_whole_archive {
                Phase::Listing(Box::new(Catalogue::new(memory)))
            } else {
                Phase::TheOneRecordAtTheStart
            },
            opened: ChargedList::within(memory),
        }
    }

    pub fn next(
        &mut self,
        tried: &PasswordsTried<'_>,
        context: &mut ModuleContext,
    ) -> Result<Option<Part<'o>>, ModuleError> {
        loop {
            match &mut self.phase {
                Phase::Listing(catalogue) => {
                    if let Indexed::Records(records) = catalogue.next(&self.object, context)? {
                        self.phase = self.reading_each(records, context)?;
                    }
                }
                Phase::TheOneRecordAtTheStart => {
                    let record = self.the_record_at_the_start(context)?;
                    self.phase = self.reading_each(record.into_iter(), context)?;
                }
                Phase::Reading {
                    statements,
                    next,
                    working,
                } => {
                    if let Some(reading) = working {
                        match reading.next(tried, &mut self.opened, context)? {
                            Next::Part(part) => return Ok(Some(part)),
                            Next::GoneOn => {}
                            Next::Finished => *working = None,
                        }
                        continue;
                    }
                    let told = told_of_the_same_reading(statements.as_slice(), *next);
                    if told.is_empty() {
                        self.phase = Phase::Finished;
                        continue;
                    }
                    *next = told.end;
                    let told = statements.as_slice().get(told).unwrap_or_default();
                    *working = OneReading::begun(told, &self.object, tried, context)?.map(Box::new);
                }
                Phase::Finished => return Ok(None),
            }
        }
    }

    pub fn opened_every_one_of_a_plain_archive(
        &mut self,
        context: &ModuleContext,
    ) -> Result<bool, InputError> {
        if !self.is_a_whole_archive || self.opened.is_empty() {
            return Ok(false);
        }
        self.opened.sort_unstable();
        plain_form::holds_only(
            &self.object,
            self.opened.as_slice(),
            context.regenerated_reading(),
        )
    }

    fn the_record_at_the_start(
        &self,
        context: &ModuleContext,
    ) -> Result<Option<Record>, InputError> {
        let told = context.told_by_its_listing();
        let sizes = match told {
            Some(ToldByItsListing {
                read_as: ReadAs::DataAlone { .. },
                ..
            }) => return Ok(None),
            Some(told) => SizesTold::ByTheListingItIsReadBy(DeclaredSizes {
                compressed: told.compressed_size,
                real: told.real_size,
            }),
            None => SizesTold::Nowhere,
        };
        let LocalParse::Accepted { mut record, .. } =
            local_record_at(&self.object, 0, sizes, POSITION_INSIDE_ANOTHER)?
        else {
            return Ok(None);
        };
        if let Some(told) = told {
            record.compressed_size = told.compressed_size;
            record.real_size = told.real_size;
            record.method = told.method;
        }
        Ok(Some(record))
    }

    fn reading_each(
        &self,
        records: impl Iterator<Item = Record>,
        context: &mut ModuleContext,
    ) -> Result<Phase<'o>, InputError> {
        let mut statements = ChargedList::within(context.regenerated_reading());
        for (position, record) in (0u64..).zip(records) {
            let Some(told) = Statement::of(&record, position, &self.object)? else {
                continue;
            };
            if !statements.pushed(told) {
                context.reached_silently(Limit::RegeneratedReadingMemory);
                break;
            }
        }
        in_the_order_each_reading_is_first_told_of(&mut statements);
        Ok(Phase::Reading {
            statements,
            next: 0,
            working: None,
        })
    }
}

fn in_the_order_each_reading_is_first_told_of(statements: &mut ChargedList<Statement>) {
    statements.sort_by_key(|told| (told.read, told.position));
    let mut first: Option<(ReadOneWay, u64)> = None;
    statements.for_each_mut(|told| {
        let first_position = match first {
            Some((read, position)) if read == told.read => position,
            _ => told.position,
        };
        first = Some((told.read, first_position));
        told.first_position = first_position;
    });
    statements.sort_by_key(|told| (told.first_position, told.position));
}

fn told_of_the_same_reading(statements: &[Statement], from: usize) -> Range<usize> {
    let left = statements.get(from..).unwrap_or_default();
    let alike = left.first().map_or(0, |first| {
        left.iter()
            .take_while(|told| told.first_position == first.first_position)
            .count()
    });
    from..from.saturating_add(alike)
}

enum Next<'o> {
    Part(Part<'o>),
    GoneOn,
    Finished,
}

impl<'o> OneReading<'o> {
    fn begun(
        statements: &[Statement],
        archive: &Object<'o>,
        tried: &PasswordsTried<'_>,
        context: &ModuleContext,
    ) -> Result<Option<Self>, InputError> {
        let Some(read) = statements.first().map(|told| told.read) else {
            return Ok(None);
        };
        let Some(data) = archive.window(read.data_at, read.packed) else {
            return Ok(None);
        };
        let Some(encrypted) = EncryptedData::of(&data)? else {
            return Ok(None);
        };
        let work = context.work();
        let ends = tried.ends_of(encrypted.header, &work)?;
        let told = ToldOfOneReading::by(statements);
        let mut chosen = Vec::new();
        for check in &told.checks {
            charge_looked_through(&ends, &work)?;
            if let Some(password) = ends.iter().position(|end| check.pass(*end))
                && !chosen.contains(&password)
            {
                chosen.push(password);
            }
        }
        let as_chosen = chosen
            .iter()
            .map(|password| Trial {
                password: *password,
                way: 0,
            })
            .collect();
        Ok(Some(Self {
            read,
            encrypted,
            ends,
            not_met_yet: told.contents.clone(),
            told,
            chosen,
            as_chosen,
            others: None,
            broke_off: None,
        }))
    }

    fn how_packed(&self, way: usize) -> Option<HowPacked> {
        self.read.ways().get(way).map(|how| how(&self.read))
    }

    fn next(
        &mut self,
        tried: &PasswordsTried<'_>,
        opened: &mut ChargedList<OpenedMember>,
        context: &mut ModuleContext,
    ) -> Result<Next<'o>, ModuleError> {
        if let Some(trial) = self.as_chosen.pop_front() {
            let part = self.read_as_chosen(trial, tried, opened, context)?;
            return Ok(part.map_or(Next::GoneOn, Next::Part));
        }
        if !self.not_met_yet.is_empty()
            && let Some(next) = self.read_by_another(tried, opened, context)?
        {
            return Ok(next);
        }
        let part = self.what_it_held_before_its_damage(tried, context)?;
        Ok(part.map_or(Next::Finished, Next::Part))
    }

    fn read_as_chosen(
        &mut self,
        trial: Trial,
        tried: &PasswordsTried<'_>,
        opened: &mut ChargedList<OpenedMember>,
        context: &mut ModuleContext,
    ) -> Result<Option<Part<'o>>, ModuleError> {
        let (Some(keyed), Some(how)) = (tried.cipher(trial.password), self.how_packed(trial.way))
        else {
            return Ok(None);
        };
        let deciphered = self.encrypted.deciphered_by(keyed, context.work());
        let given = ContentGiven::of(
            how,
            &deciphered,
            context.largest_file(),
            context.produce()?,
            context.most_written_before_admission(),
        )?;
        if let (Decoded::Failed { length }, HowPacked::By(method)) = (&given.decoded, how) {
            if *length > LARGEST_OBJECT_LEFT_UNSCANNED && self.read.says_its_data_is_compressed() {
                self.broke_off = Some((method, trial.password));
            }
            given.released();
            return Ok(None);
        }
        if matches!(given.extent, Extent::Cut { .. }) {
            context.reached_silently(Limit::LargestFile);
        }
        if let Err(limit) = context.admit_a_part(given.length()) {
            context.reached_silently(limit);
            given.released();
            return Ok(None);
        }
        if self.is_opened_with(&given, opened) {
            self.not_met_yet.remove(&given.check());
        }
        self.as_chosen.push_front(Trial {
            way: trial.way.saturating_add(1),
            ..trial
        });
        Ok(Some(self.part(given, FoundBy::TheReference, context)))
    }

    fn is_opened_with(&self, given: &ContentGiven, opened: &mut ChargedList<OpenedMember>) -> bool {
        let is_opened = given.is_whole()
            && given.read == self.read.packed_content()
            && self.told.contents.contains(&given.check());
        is_opened
            && opened.pushed(OpenedMember {
                read: self.read,
                check: given.check(),
                length: given.length(),
            })
    }

    fn read_by_another(
        &mut self,
        tried: &PasswordsTried<'_>,
        opened: &mut ChargedList<OpenedMember>,
        context: &mut ModuleContext,
    ) -> Result<Option<Next<'o>>, ModuleError> {
        if !context.content_the_reference_passes_over_is_scanned()
            || context.its_member() == ItsMember::ScannedInAPart
        {
            return Ok(None);
        }
        let Some(work) = context.work_beyond_the_reference() else {
            return Ok(None);
        };
        let not_looked_through_yet = self.others.is_none();
        let Some(trial) = self.next_other() else {
            return Ok(None);
        };
        if let Some(limit) = context.no_place_beyond_the_reference() {
            context.reached_beyond_the_reference(limit);
            self.not_met_yet.clear();
            return Ok(Some(Next::GoneOn));
        }
        let (Some(keyed), Some(how)) = (tried.cipher(trial.password), self.how_packed(trial.way))
        else {
            return Ok(Some(Next::GoneOn));
        };
        let looked_through = if not_looked_through_yet {
            charge_looked_through(&self.ends, &work)
        } else {
            Ok(())
        };
        let read = looked_through.map_err(ModuleError::from).and_then(|()| {
            ContentGiven::of(
                how,
                &self.encrypted.deciphered_by(keyed, work),
                context.largest_file(),
                context.produce_beyond_the_reference()?,
                u64::MAX,
            )
        });
        let Some(given) = contained_beyond_the_reference(FoundBy::DebarAlone, read, context)?
        else {
            self.not_met_yet.clear();
            return Ok(Some(Next::GoneOn));
        };
        if matches!(given.decoded, Decoded::Failed { .. })
            || given.length() == 0
            || !self.not_met_yet.remove(&given.check())
        {
            given.released();
            return Ok(Some(Next::GoneOn));
        }
        if matches!(given.extent, Extent::Cut { .. }) {
            context.reached_beyond_the_reference(Limit::LargestFile);
        }
        self.is_opened_with(&given, opened);
        let part = self.part(given, FoundBy::DebarAlone, context);
        Ok(Some(Next::Part(part)))
    }

    fn next_other(&mut self) -> Option<Trial> {
        let ways = self.read.ways().len();
        let others = self.others.get_or_insert_with(|| Others {
            last_bytes: self.told.last_bytes(),
            next: Trial {
                password: 0,
                way: 0,
            },
        });
        loop {
            let Trial { password, way } = others.next;
            let [_, last] = *self.ends.get(password)?;
            let may_open_it = others.last_bytes.contains(&last) && !self.chosen.contains(&password);
            if may_open_it && way < ways {
                others.next.way = way.saturating_add(1);
                return Some(others.next).map(|next| Trial { way, ..next });
            }
            others.next = Trial {
                password: password.saturating_add(1),
                way: 0,
            };
        }
    }

    fn what_it_held_before_its_damage(
        &mut self,
        tried: &PasswordsTried<'_>,
        context: &mut ModuleContext,
    ) -> Result<Option<Part<'o>>, ModuleError> {
        let met_one = self.not_met_yet.len() < self.told.contents.len();
        let Some((method, password)) = self.broke_off.take().filter(|_| !met_one) else {
            return Ok(None);
        };
        let (Some(work), Some(keyed)) =
            (context.work_beyond_the_reference(), tried.cipher(password))
        else {
            return Ok(None);
        };
        let deciphered = self.encrypted.deciphered_by(keyed, work);
        let ahead = decoded_before_the_damage(method, &deciphered, context)?;
        Ok(ahead.map(|DecodedAhead { decoded, read }| Part {
            bytes: PartBytes::Decoded {
                kept: decoded,
                from: self.read_from(read, context),
                ended: DecodingEnd::BeforeIt,
            },
            role: PartRole::Child {
                kind: None,
                found_by: FoundBy::DebarAlone,
            },
        }))
    }

    fn part(&self, given: ContentGiven, found_by: FoundBy, context: &ModuleContext) -> Part<'o> {
        let ended = match given.decoded {
            Decoded::Whole { .. } => DecodingEnd::WhereTheFormatEndsIt,
            Decoded::CutShort { .. } | Decoded::Failed { .. } => DecodingEnd::BeforeIt,
        };
        Part {
            bytes: PartBytes::Decoded {
                from: self.read_from(given.read, context),
                kept: given.kept(),
                ended,
            },
            role: PartRole::Child {
                kind: None,
                found_by,
            },
        }
    }

    fn read_from(&self, read: u64, context: &ModuleContext) -> ReadFrom {
        let mut lies = WhereItLies::noted_in(context.accounts());
        lies.read_on_from(ObjectWindow {
            offset: self.read.data_at,
            length: read
                .saturating_add(self.read.packed)
                .saturating_sub(self.read.packed_content()),
        });
        ReadFrom::TheObject(Box::new(lies))
    }
}

fn charge_looked_through(ends: &[HeaderEnd], work: &WorkMeter) -> Result<(), InputError> {
    work.charge_bytes_within_the_budget(
        ByteWork::Searched,
        u64::try_from(size_of_val(ends)).unwrap_or(u64::MAX),
    )
}

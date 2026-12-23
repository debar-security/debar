use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, VecDeque};
use std::rc::Rc;

use debar_image::{FoundBy, ObjectKind};
use debar_platform::input::{InputError, ObjectBytes};

use crate::byte_store::released_unfinished;
use crate::context::ModuleContext;
use crate::facts::{Fact, Unsupported};
use crate::limits::{Extent, Limit};
use crate::module::{ModuleError, ModuleOutput, Part, PartBytes, PartRole};
use crate::object::{Object, Regenerable};
use crate::ole2::compressed_container::{
    Records, StreamedContainer, decompressed, starts_as_a_container,
};
use crate::ole2::drawing_group_pictures::drawing_group_pictures;
use crate::ole2::macro_sheet_listing::{ListingEnd, MacroSheetListing};
use crate::ole2::packaged_files::file_packaged_in;
use crate::ole2::project_text::{ProjectSegment, ProjectUnread, project_text};
use crate::ole2::project_text_reading::{LocatedSegment, ProjectTextReading, checked_text};
use crate::ole2::sectors::Sectors;
use crate::ole2::stream_bytes::{ChainedStream, StreamChain};
use crate::ole2::zlib_stream::{HeldAtTheDamage, inflate};
use crate::pulled::{Reading, pull_into};

const COMPRESSED_STREAM_MARK_AT: u64 = 4;
const COMPRESSED_STREAM_MARK: [u8; 2] = [0x78, 0x9c];
pub const BYTES_SHOWING_THE_COMPRESSED_STREAM_MARK: u64 = 6;

pub fn carries_the_compressed_stream_mark(stream: &ChainedStream<'_>) -> Result<bool, InputError> {
    let mark_end = COMPRESSED_STREAM_MARK_AT.saturating_add(COMPRESSED_STREAM_MARK.length());
    if stream.length() < mark_end {
        return Ok(false);
    }
    let mut mark = [0u8; 2];
    stream.read_at(COMPRESSED_STREAM_MARK_AT, &mut mark)?;
    Ok(mark == COMPRESSED_STREAM_MARK)
}

pub fn inflated_stream<'o>(
    stream: ChainedStream<'o>,
    held_at_the_damage: HeldAtTheDamage,
    context: &mut ModuleContext,
    pending: &mut VecDeque<ModuleOutput<'o>>,
) -> Result<(), ModuleError> {
    let Some(reading_charged) =
        context.regenerated_reading_charged(stream.most_reading_state_bytes())
    else {
        return Ok(());
    };
    let Some(compressed) = Object::regenerable(Box::new(stream), context.work(), reading_charged)
        .onward_from(COMPRESSED_STREAM_MARK_AT)
    else {
        return Ok(());
    };
    let left = context.scan_bytes_left();
    let cut = match (context.largest_file(), left) {
        (Some(largest), Some(left)) => Some(largest.min(left)),
        (largest, left) => largest.or(left),
    };
    let mut production = context.produce()?;
    let (inflation, extent) = inflate(&compressed, cut, held_at_the_damage, production.as_mut())?;
    if let Extent::Cut {
        dropped_bytes_end_at,
    } = extent
    {
        context.reached(if left.is_some_and(|left| dropped_bytes_end_at > left) {
            Limit::LargestScan
        } else {
            Limit::LargestFile
        });
    }
    if inflation.left_something_once_its_damage_is_named(FoundBy::TheReference, context) {
        pending.push_back(child(PartBytes::Kept(production.finished())));
    }
    Ok(())
}

pub fn file_of_the_package<'o>(
    stream: ChainedStream<'o>,
    context: &mut ModuleContext,
    pending: &mut VecDeque<ModuleOutput<'o>>,
) -> Result<(), ModuleError> {
    let Some(reading_charged) =
        context.regenerated_reading_charged(stream.most_reading_state_bytes())
    else {
        return Ok(());
    };
    let stream = Object::regenerable(Box::new(stream), context.work(), reading_charged);
    let file = file_packaged_in(&stream)?;
    if file.damaged {
        context.reached_silently(Limit::DamagedStructure);
    }
    if let Some(bytes) = file.bytes {
        pending.push_back(child(PartBytes::Regenerable(Box::new(bytes))));
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamsOfOneName {
    FirstThatConverts,
    Every,
}

pub struct StreamsBesideAProject<'s> {
    pub named: &'s dyn Fn(&str) -> Result<Vec<StreamChain>, InputError>,
    pub of_one_name: StreamsOfOneName,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProjectStreams {
    Found,
    SomeMissing,
}

pub fn project_text_of<'o>(
    sectors: &Rc<Sectors<'o>>,
    dir: StreamChain,
    beside_it: &StreamsBesideAProject<'_>,
    context: &mut ModuleContext,
    pending: &mut VecDeque<ModuleOutput<'o>>,
) -> Result<ProjectStreams, ModuleError> {
    let work = context.work();
    let (located, streams) = match located_project(sectors, dir, beside_it, context)? {
        ProjectLocation::Located(located, streams) => (located, streams),
        ProjectLocation::LeftOutAndNamed | ProjectLocation::NotAProject => {
            return Ok(ProjectStreams::Found);
        }
        ProjectLocation::WithoutUnicodeModuleNames => {
            if context.records_wanted() || context.facts_wanted() {
                pending.push_back(ModuleOutput::Fact(Fact::Unsupported(
                    Unsupported::VbaProjectWithoutUnicodeModuleNames,
                )));
            }
            return Ok(ProjectStreams::Found);
        }
        ProjectLocation::Damaged => {
            context.reached_silently(Limit::DamagedStructure);
            return Ok(ProjectStreams::Found);
        }
    };
    let checked = checked_text(sectors, located, context.largest_vba_module(), &work)?;
    if checked.cut_by_the_module_size {
        context.reached_silently(Limit::LargestVbaModule);
    }
    let mut reading = ProjectTextReading::new(Rc::clone(sectors), checked.segments, work);
    let mut production = context.produce()?;
    let pulled = pull_into(
        &mut reading,
        production.as_mut(),
        context.most_written_before_admission(),
    )?;
    if context.admit_a_view(pulled.length).is_ok() {
        pending.push_back(matched_as_a_script(PartBytes::Kept(production.finished())));
    }
    Ok(streams)
}

fn located_project(
    sectors: &Rc<Sectors<'_>>,
    dir: StreamChain,
    beside_it: &StreamsBesideAProject<'_>,
    context: &mut ModuleContext,
) -> Result<ProjectLocation, InputError> {
    let Some(dir_stream) = ChainedStream::measured(Rc::clone(sectors), dir)? else {
        return Ok(ProjectLocation::LeftOutAndNamed);
    };
    let work = context.work();
    let mut compressed = StreamedContainer::new(dir_stream, Reading::First);
    let unread = if starts_as_a_container(&mut compressed)? {
        ProjectLocation::Damaged
    } else {
        ProjectLocation::NotAProject
    };
    let mut room_for_the_records = Vec::new();
    let records = match decompressed(&mut compressed, work, &mut |bytes| {
        context
            .charge_or_name_the_limit(bytes)
            .map(|charged| room_for_the_records.push(charged))
    })? {
        Records::Written(records) => records,
        Records::Unreadable => return Ok(unread),
        Records::LeftOutUnder(_) => return Ok(ProjectLocation::LeftOutAndNamed),
    };
    let segments = match project_text(&records) {
        Ok(segments) => segments,
        Err(ProjectUnread::Damaged) => return Ok(unread),
        Err(ProjectUnread::WithoutUnicodeModuleNames) => {
            return Ok(ProjectLocation::WithoutUnicodeModuleNames);
        }
    };
    let mut streams_named: BTreeMap<String, Rc<[StreamChain]>> = BTreeMap::new();
    let mut streams = ProjectStreams::Found;
    let mut located = Vec::new();
    for segment in segments {
        let source = match segment {
            ProjectSegment::Text(text) => {
                located.push(LocatedSegment::Text(text));
                continue;
            }
            ProjectSegment::Source(source) => source,
        };
        let chains = match streams_named.entry(source.stream_name.clone()) {
            Entry::Occupied(looked_up) => Rc::clone(looked_up.get()),
            Entry::Vacant(place) => {
                Rc::clone(place.insert((beside_it.named)(&source.stream_name)?.into()))
            }
        };
        if chains.is_empty() {
            streams = ProjectStreams::SomeMissing;
        }
        let of = |chains| LocatedSegment::Source {
            stream_name: source.stream_name.clone(),
            chains,
            offset: source.offset,
            codepage: source.codepage,
        };
        match beside_it.of_one_name {
            StreamsOfOneName::FirstThatConverts => located.push(of(chains)),
            StreamsOfOneName::Every if chains.is_empty() => located.push(of(chains)),
            StreamsOfOneName::Every => {
                located.extend(chains.iter().map(|chain| of(Rc::from([*chain]))));
            }
        }
    }
    Ok(ProjectLocation::Located(located, streams))
}

pub fn listing_and_pictures_of<'o>(
    workbook: &ChainedStream<'o>,
    context: &mut ModuleContext,
    pending: &mut VecDeque<ModuleOutput<'o>>,
) -> Result<(), ModuleError> {
    match listing(workbook, context)? {
        Listing::Damaged => {
            context.reached_silently(Limit::DamagedStructure);
            return Ok(());
        }
        Listing::PastALimit => {}
        Listing::Whole(bytes) => pending.push_back(matched_as_a_script(bytes)),
    }
    drawing_group_pictures(workbook, context, pending)
}

enum Listing<'o> {
    Whole(PartBytes<'o>),
    PastALimit,
    Damaged,
}

fn listing<'o>(
    workbook: &ChainedStream<'_>,
    context: &mut ModuleContext,
) -> Result<Listing<'o>, ModuleError> {
    let mut lines = MacroSheetListing::new(workbook, context.work());
    let mut production = context.produce()?;
    let pulled = pull_into(
        &mut lines,
        production.as_mut(),
        context.most_written_before_admission(),
    )?;
    let listing = match pulled.ending {
        ListingEnd::Damaged => Listing::Damaged,
        ListingEnd::Whole if context.admit_a_view(pulled.length).is_err() => Listing::PastALimit,
        ListingEnd::Whole => return Ok(Listing::Whole(PartBytes::Kept(production.finished()))),
    };
    released_unfinished(production);
    Ok(listing)
}

enum ProjectLocation {
    Located(Vec<LocatedSegment>, ProjectStreams),
    Damaged,
    NotAProject,
    WithoutUnicodeModuleNames,
    LeftOutAndNamed,
}

pub const fn child(bytes: PartBytes<'_>) -> ModuleOutput<'_> {
    child_found_by(FoundBy::TheReference, bytes)
}

pub const fn child_found_by(found_by: FoundBy, bytes: PartBytes<'_>) -> ModuleOutput<'_> {
    ModuleOutput::Part(Part {
        bytes,
        role: PartRole::Child {
            kind: None,
            found_by,
        },
    })
}

const fn matched_as_a_script(bytes: PartBytes<'_>) -> ModuleOutput<'_> {
    ModuleOutput::Part(Part {
        bytes,
        role: PartRole::View {
            matched_as: ObjectKind::Script,
        },
    })
}

pub fn found_by_debar_alone(output: ModuleOutput<'_>) -> ModuleOutput<'_> {
    match output {
        ModuleOutput::Part(Part { bytes, role }) => ModuleOutput::Part(Part {
            bytes,
            role: PartRole::Child {
                kind: match role {
                    PartRole::Child { kind, .. } => kind,
                    PartRole::View { matched_as } => Some(matched_as),
                    PartRole::NormalisedChild => None,
                },
                found_by: FoundBy::DebarAlone,
            },
        }),
        output => output,
    }
}

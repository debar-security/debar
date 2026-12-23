use std::collections::VecDeque;
use std::rc::Rc;

use debar_image::{FoundBy, ObjectKind};
use debar_matching::WorkMeter;
use debar_platform::input::{InputError, ObjectBytes};

use crate::byte_store::{StoreError, released_unfinished, write_within};
use crate::context::ModuleContext;
use crate::facts::{Fact, Unsupported};
use crate::held_bytes::ChargedRoom;
use crate::limits::{Extent, Limit};
use crate::module::{ModuleError, ModuleOutput, Part, PartBytes, PartRole};
use crate::object::{Object, Regenerable};
use crate::ole2::codepages::{Decoding, Losses};
use crate::ole2::compressed_container::{
    Records, StreamedContainer, decompressed, starts_as_a_container,
};
use crate::ole2::drawing_group_pictures::drawing_group_pictures;
use crate::ole2::macro_sheet_listing::{ListingEnd, MacroSheetListing};
use crate::ole2::packaged_files::file_packaged_in;
use crate::ole2::project_text::{ProjectSegment, ProjectText, ProjectUnread};
use crate::ole2::project_text_reading::{
    LeftOutOfTheText, ModuleStreams, ProjectSources, ProjectTextReading,
};
use crate::ole2::sectors::Sectors;
use crate::ole2::stream_bytes::{ChainedStream, StreamChain};
use crate::ole2::zlib_stream::{HeldAtTheDamage, inflate};
use crate::pulled::{Pull, Reading, pull_into};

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
pub enum AsciiInTheText {
    AsWritten,
    ReadOtherwise,
}

pub fn project_text_of<'o>(
    sectors: &Rc<Sectors<'o>>,
    directories: &[StreamChain],
    beside_them: &mut dyn ModuleStreams,
    decoding: Decoding,
    context: &mut ModuleContext,
    pending: &mut VecDeque<ModuleOutput<'o>>,
) -> Result<AsciiInTheText, ModuleError> {
    let mut losses = Losses::default();
    let mut written = None;
    let mut length = 0u64;
    for directory in directories {
        let Some(directory) = ChainedStream::measured(Rc::clone(sectors), *directory)? else {
            continue;
        };
        if !beside_them.may_be_read(directory.length()) {
            context.reached_silently(Limit::ExtraSize);
            continue;
        }
        let records = match records_of_a_project(directory, context)? {
            ProjectRecords::Read(records) => records,
            ProjectRecords::NotAProject => continue,
            ProjectRecords::Unread(unread) => {
                name_an_unread_project(unread, context, pending);
                continue;
            }
        };
        let mut sources = ProjectSources::within(
            sectors,
            decoding,
            context.largest_vba_module(),
            context.work(),
            context.regenerated_reading(),
        );
        match every_source_noted(
            &records.bytes,
            decoding,
            &mut sources,
            beside_them,
            &context.work(),
        ) {
            Err(ModuleError::Store(StoreError::Refused(limit))) => {
                context.reached_silently(limit);
                continue;
            }
            noted => losses = losses.and(noted?).and(sources.losses()),
        }
        name_what_is_left_out(sources.left_out(), context);
        let production = match &mut written {
            Some(production) => production,
            None => written.insert(context.produce()?),
        };
        let mut reading = ProjectTextReading::new(&records.bytes, &sources);
        let most_written = context.most_written_before_admission();
        let refused_alike_past = context.length_past_which_every_length_is_refused_alike();
        let mut fresh = Vec::new();
        while length <= refused_alike_past && reading.pull(&mut fresh)? {
            length = length.saturating_add(fresh.as_slice().length());
            write_within(production.as_mut(), &fresh, most_written)?;
            fresh.clear();
        }
    }
    let ascii = if losses.ascii_reads_otherwise {
        AsciiInTheText::ReadOtherwise
    } else {
        AsciiInTheText::AsWritten
    };
    match (written, decoding, ascii) {
        (None, _, _) => {}
        (Some(production), Decoding::KeepingAscii, AsciiInTheText::AsWritten) => {
            released_unfinished(production);
        }
        (Some(production), _, _) => {
            if context.admit_a_view(length).is_ok() {
                pending.push_back(matched_as_a_script(PartBytes::Kept(production.finished())));
            }
        }
    }
    if losses.codepage_is_not_decoded
        && decoding == Decoding::AsTheReference
        && (context.records_wanted() || context.facts_wanted())
    {
        pending.push_back(ModuleOutput::Fact(Fact::Unsupported(
            Unsupported::VbaProjectCodePage,
        )));
    }
    Ok(ascii)
}

fn every_source_noted(
    records: &[u8],
    decoding: Decoding,
    sources: &mut ProjectSources<'_>,
    beside_it: &mut dyn ModuleStreams,
    work: &WorkMeter,
) -> Result<Losses, ModuleError> {
    let mut expected = ProjectText::of(records, decoding, work.clone());
    while let Ok(Some(segment)) = expected.next_segment() {
        if let ProjectSegment::Source(source) = segment {
            sources.expect(&source)?;
        }
    }
    let mut text = ProjectText::of(records, decoding, work.clone());
    let mut record = 0usize;
    while let Ok(Some(segment)) = text.next_segment() {
        if let ProjectSegment::Source(source) = segment {
            sources.note(record, &source, beside_it)?;
            record = record.saturating_add(1);
        }
    }
    unless_the_work_ran_out(work)?;
    if text.holds_fewer_modules_than_it_declares() {
        sources.note_a_module_not_found();
    }
    Ok(text.losses())
}

fn unless_the_work_ran_out(work: &WorkMeter) -> Result<(), InputError> {
    if work.ran_out() {
        return Err(InputError::WorkSpent);
    }
    Ok(())
}

fn name_what_is_left_out(left_out: LeftOutOfTheText, context: &mut ModuleContext) {
    for (is_left_out, limit) in [
        (left_out.cut_by_the_module_size, Limit::LargestVbaModule),
        (left_out.damaged, Limit::DamagedStructure),
        (left_out.read_too_often, Limit::ExtraSize),
    ] {
        if is_left_out {
            context.reached_silently(limit);
        }
    }
}

fn name_an_unread_project(
    unread: ProjectUnread,
    context: &mut ModuleContext,
    pending: &mut VecDeque<ModuleOutput<'_>>,
) {
    match unread {
        ProjectUnread::Damaged => context.reached_silently(Limit::DamagedStructure),
        ProjectUnread::WithoutUnicodeModuleNames => {
            if context.records_wanted() || context.facts_wanted() {
                pending.push_back(ModuleOutput::Fact(Fact::Unsupported(
                    Unsupported::VbaProjectWithoutUnicodeModuleNames,
                )));
            }
        }
    }
}

struct HeldRecords {
    bytes: Vec<u8>,
    _charged: Vec<ChargedRoom>,
}

enum ProjectRecords {
    Read(HeldRecords),
    NotAProject,
    Unread(ProjectUnread),
}

fn records_of_a_project(
    directory: ChainedStream<'_>,
    context: &mut ModuleContext,
) -> Result<ProjectRecords, InputError> {
    let work = context.work();
    let mut compressed = StreamedContainer::new(directory, Reading::First);
    let damaged = if starts_as_a_container(&mut compressed)? {
        ProjectRecords::Unread(ProjectUnread::Damaged)
    } else {
        ProjectRecords::NotAProject
    };
    let mut charged = Vec::new();
    let bytes = match decompressed(&mut compressed, work.clone(), &mut |bytes| {
        context
            .charge_or_name_the_limit(bytes)
            .map(|room| charged.push(room))
    })? {
        Records::Written(bytes) => bytes,
        Records::Unreadable => return Ok(damaged),
        Records::LeftOutUnder(_) => return Ok(ProjectRecords::NotAProject),
    };
    let mut text = ProjectText::of(&bytes, Decoding::AsTheReference, work.clone());
    loop {
        let segment = text.next_segment();
        unless_the_work_ran_out(&work)?;
        match segment {
            Ok(Some(_)) => {}
            Ok(None) => break,
            Err(ProjectUnread::Damaged) => return Ok(damaged),
            Err(unread) => return Ok(ProjectRecords::Unread(unread)),
        }
    }
    Ok(ProjectRecords::Read(HeldRecords {
        bytes,
        _charged: charged,
    }))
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

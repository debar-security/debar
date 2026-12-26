use std::collections::VecDeque;
use std::rc::Rc;

use debar_image::{FoundBy, ObjectKind};
use debar_matching::WorkMeter;
use debar_platform::input::{InputError, ObjectBytes};

use crate::accounts::{DecodingEnd, ReadFrom, Settlement};
use crate::byte_store::{Production, StoreError, released_unfinished, write_within};
use crate::context::ModuleContext;
use crate::facts::{Fact, Unsupported};
use crate::held_bytes::ChargedRoom;
use crate::limits::{Extent, Limit};
use crate::module::{ModuleError, ModuleOutput, Part, PartBytes, PartRole};
use crate::object::{Object, Regenerable};
use crate::ole2::codepages::{Decoding, Losses};
use crate::ole2::compressed_container::{
    Records, RecordsRead, StreamedContainer, decompressed, starts_as_a_container,
};
use crate::ole2::drawing_group_pictures::drawing_group_pictures;
use crate::ole2::macro_sheet_listing::{ListingEnd, MacroSheetListing};
use crate::ole2::packaged_files::file_packaged_in;
use crate::ole2::project_text::{ProjectSegment, ProjectText, ProjectUnread};
use crate::ole2::project_text_reading::{
    LeftOutOfTheText, ModuleStreams, ProjectSources, ProjectTextReading, ReadAs,
};
use crate::ole2::sectors::Sectors;
use crate::ole2::source_decompression::SourceReading;
use crate::ole2::stream_bytes::{ChainedStream, InsideAStream, StreamChain};
use crate::ole2::stream_texts::SourceDamage;
use crate::ole2::zlib_stream::{InflatedStream, Inflation, inflate};
use crate::pulled::{Pull, Reading, pull_into};
use crate::raw_deflate_stream::{self, AfterTheStep, RawInflated, StopsAt};

const COMPRESSED_STREAM_MARK_AT: u64 = 4;
const BYTES_THAT_INFLATE_ONLY_WHERE_COMPRESSED: u64 = 256;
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompressedAs {
    ZlibBehindItsSize,
    RawDeflate(StopsAt),
}

impl CompressedAs {
    const fn starts_at(self) -> u64 {
        match self {
            Self::ZlibBehindItsSize => COMPRESSED_STREAM_MARK_AT,
            Self::RawDeflate(_) => 0,
        }
    }

    fn inflate(
        self,
        compressed: &Object<'_>,
        largest_file: Option<u64>,
        production: &mut dyn Production,
    ) -> Result<InflatedStream, ModuleError> {
        match self {
            Self::ZlibBehindItsSize => inflate(compressed, largest_file, production),
            Self::RawDeflate(stops_at) => {
                inflated_from_raw_deflate(compressed, stops_at, largest_file, production)
            }
        }
    }
}

fn inflated_from_raw_deflate(
    compressed: &Object<'_>,
    stops_at: StopsAt,
    largest_file: Option<u64>,
    production: &mut dyn Production,
) -> Result<InflatedStream, ModuleError> {
    let RawInflated {
        produced,
        ended,
        extent,
        read,
    } = raw_deflate_stream::inflate(compressed, stops_at, largest_file, production)?;
    let inflation = match (&extent, ended) {
        (Extent::Cut { .. }, _) | (Extent::Whole, AfterTheStep::Ended) => Inflation::Whole,
        (Extent::Whole, AfterTheStep::More) => Inflation::WithoutItsEnd,
        (Extent::Whole, AfterTheStep::CutShort | AfterTheStep::Damaged) if produced == 0 => {
            Inflation::Failed
        }
        (Extent::Whole, AfterTheStep::CutShort | AfterTheStep::Damaged) => Inflation::InPart,
    };
    Ok(InflatedStream {
        inflation,
        extent,
        read,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotWhole {
    Damaged,
    NeverCompressed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InflatedUpTo {
    TheEnd(u64),
    ByteTheReferenceStopsAt,
}

pub struct Compressed<'n> {
    pub method: CompressedAs,
    pub begins_at: u64,
    pub not_whole: &'n mut dyn FnMut(&mut ModuleContext) -> Result<NotWhole, ModuleError>,
}

impl<'n> Compressed<'n> {
    pub fn from_its_start(
        method: CompressedAs,
        not_whole: &'n mut dyn FnMut(&mut ModuleContext) -> Result<NotWhole, ModuleError>,
    ) -> Self {
        Self {
            method,
            begins_at: 0,
            not_whole,
        }
    }
}

pub fn inflated_stream<'o>(
    stream: Box<dyn Regenerable + 'o>,
    Compressed {
        method,
        begins_at,
        not_whole,
    }: Compressed<'_>,
    context: &mut ModuleContext,
    pending: &mut VecDeque<ModuleOutput<'o>>,
) -> Result<Option<InflatedUpTo>, ModuleError> {
    if stream.length() == 0 {
        return Ok(None);
    }
    let Some(reading_charged) =
        context.regenerated_reading_charged(stream.most_reading_state_bytes())
    else {
        return Ok(None);
    };
    let owed = context.content_owed();
    let lies = stream.where_it_lies();
    let Some(compressed) = Object::regenerable(stream, context.work(), reading_charged)
        .onward_from(method.starts_at())
    else {
        return Ok(None);
    };
    let left = context.scan_bytes_left();
    let cut = match (context.largest_file(), left) {
        (Some(largest), Some(left)) => Some(largest.min(left)),
        (largest, left) => largest.or(left),
    };
    let mut production = context.produce()?;
    let InflatedStream {
        inflation,
        extent,
        read,
    } = method.inflate(&compressed, cut, production.as_mut())?;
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
    let ended = match (&inflation, inflation.end()) {
        (Inflation::Whole, end) => end,
        (Inflation::WithoutItsEnd, _) if context.beyond_the_reference().is_some() => {
            DecodingEnd::WhereTheFormatEndsIt
        }
        (_, early) => match not_whole(context)? {
            NotWhole::NeverCompressed if matches!(inflation, Inflation::Failed) => {
                released_unfinished(production);
                owed.was_never_of_this_format("a Hangul stream that was never compressed");
                return Ok(None);
            }
            NotWhole::NeverCompressed if read < BYTES_THAT_INFLATE_ONLY_WHERE_COMPRESSED => {
                DecodingEnd::WhereTheFormatEndsIt
            }
            NotWhole::Damaged | NotWhole::NeverCompressed => {
                let found_by = FoundBy::TheReference;
                if let Err(named) = inflation.left_something_or_named_its_damage(found_by, context)
                {
                    named.settles(owed);
                    return Ok(None);
                }
                early
            }
        },
    };
    let read = begins_at
        .saturating_add(method.starts_at())
        .saturating_add(read);
    let up_to = match (&inflation, &extent) {
        (Inflation::Whole, Extent::Whole) => Some(InflatedUpTo::TheEnd(read)),
        (Inflation::WithoutItsEnd, _) => Some(InflatedUpTo::ByteTheReferenceStopsAt),
        _ => None,
    };
    pending.push_back(owed.handed_on_as(part_found_by(
        FoundBy::TheReference,
        PartBytes::Decoded {
            kept: production.finished(),
            from: lies.map_or(ReadFrom::BytesOtherPartsHold, |lies| {
                ReadFrom::TheObject(Box::new(lies.up_to(read)))
            }),
            ended,
        },
    )));
    Ok(up_to)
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
        let file = InsideAStream::of_a_stream_handed_on(bytes, context.accounts());
        pending.push_back(child(PartBytes::Regenerable(Box::new(file))));
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum AsciiInTheText {
    #[default]
    AsWritten,
    ReadOtherwise,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ProjectTextRead {
    pub ascii: AsciiInTheText,
    pub is_read_otherwise: bool,
    pub is_damaged: bool,
}

pub fn project_texts_as_the_format_defines(
    text_read: &mut dyn FnMut(ReadAs) -> Result<ProjectTextRead, ModuleError>,
) -> Result<ProjectTextRead, ModuleError> {
    let mut decoded = |decoding| {
        text_read(ReadAs {
            decoding,
            sources: SourceReading::AsTheFormatDefines,
        })
    };
    let read = decoded(Decoding::AsTheReference)?;
    if read.ascii == AsciiInTheText::ReadOtherwise {
        decoded(Decoding::KeepingAscii)?;
    }
    Ok(read)
}

pub fn project_text_of<'o>(
    sectors: &Rc<Sectors<'o>>,
    directories: &[StreamChain],
    beside_them: &mut dyn ModuleStreams,
    read_as: ReadAs,
    context: &mut ModuleContext,
    pending: &mut VecDeque<ModuleOutput<'o>>,
) -> Result<ProjectTextRead, ModuleError> {
    let decoding = read_as.decoding;
    let mut read = ProjectTextRead::default();
    let mut losses = Losses::default();
    let mut written = None;
    let mut owed_for_the_text = None;
    let mut length = 0u64;
    for chain in directories {
        let Some(directory) = ChainedStream::measured(Rc::clone(sectors), *chain)? else {
            continue;
        };
        if !beside_them.may_be_read(*chain, directory.length(), read_as.sources) {
            context.reached_silently(Limit::ExtraSize);
            continue;
        }
        let directory = directory_read(directory, read_as.sources, context)?;
        read.is_read_otherwise |= directory.is_read_otherwise;
        read.is_damaged |= directory.is_damaged;
        let records = match directory.records {
            ProjectRecords::Read(records) => records,
            ProjectRecords::NotAProject => {
                context
                    .content_owed()
                    .was_never_of_this_format("a dir stream that is no compressed container");
                continue;
            }
            ProjectRecords::LeftOutUnder(limit) => {
                let owed = context.content_owed();
                context.left_out_under(limit).settles(owed);
                continue;
            }
            ProjectRecords::Unread(unread) => {
                name_an_unread_project(unread, context, pending);
                continue;
            }
        };
        let mut sources = ProjectSources::within(
            sectors,
            read_as,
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
                let owed = context.content_owed();
                context.left_out_under(limit).settles(owed);
                continue;
            }
            noted => losses = losses.and(noted?).and(sources.losses()),
        }
        read.is_read_otherwise |= sources.left_out().is_read_otherwise;
        read.is_damaged |= is_named_damaged(sources.left_out().damage, context);
        name_what_is_left_out(sources.left_out(), context);
        let production = match &mut written {
            Some(production) => production,
            None => written.insert(context.produce()?),
        };
        if decoding == Decoding::AsTheReference || losses.ascii_reads_otherwise {
            owed_for_the_text.get_or_insert_with(|| context.content_owed());
        }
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
    if losses.ascii_reads_otherwise {
        read.ascii = AsciiInTheText::ReadOtherwise;
    }
    match (written, owed_for_the_text) {
        (Some(production), Some(owed)) => {
            if let Err(limit) = context.admit_a_view(length) {
                context.left_out_under(limit).settles(owed);
            } else {
                pending.push_back(owed.handed_on_as(matched_as_a_script(production.finished())));
            }
        }
        (Some(production), None) => released_unfinished(production),
        (None, _) => {}
    }
    if losses.codepage_is_not_decoded
        && decoding == Decoding::AsTheReference
        && (context.records_wanted() || context.facts_wanted())
    {
        pending.push_back(ModuleOutput::Fact(Fact::Unsupported(
            Unsupported::VbaProjectCodePage,
        )));
    }
    Ok(read)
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
    if text.may_hold_a_module_not_read() {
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

const fn is_named_damaged(damage: SourceDamage, context: &ModuleContext) -> bool {
    match damage {
        SourceDamage::None => false,
        SourceDamage::CopiesFromBeforeItsStart => context.records_wanted(),
        SourceDamage::LeavesSourceUnread => true,
    }
}

fn name_what_is_left_out(left_out: LeftOutOfTheText, context: &mut ModuleContext) {
    for (is_left_out, limit) in [
        (left_out.cut_by_the_module_size, Limit::LargestVbaModule),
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
        ProjectUnread::Damaged => {}
        ProjectUnread::WithoutUnicodeModuleNames => {
            let owed = context.content_owed();
            if context.records_wanted() || context.facts_wanted() {
                pending.push_back(owed.named_by(Fact::Unsupported(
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
    LeftOutUnder(Limit),
    Unread(ProjectUnread),
}

struct DirectoryRead {
    records: ProjectRecords,
    is_read_otherwise: bool,
    is_damaged: bool,
}

fn directory_read(
    directory: ChainedStream<'_>,
    reading: SourceReading,
    context: &mut ModuleContext,
) -> Result<DirectoryRead, InputError> {
    let work = context.work();
    let mut compressed = StreamedContainer::new(directory, Reading::First);
    let is_a_container = starts_as_a_container(&mut compressed)?;
    let mut charged = Vec::new();
    let RecordsRead {
        records,
        are_read_otherwise,
        are_damaged,
    } = decompressed(reading, &mut compressed, work.clone(), &mut |bytes| {
        context
            .charge_or_name_the_limit(bytes)
            .map(|room| charged.push(room))
    })?;
    let records = match records {
        Records::Written(bytes) => records_of_a_project(bytes, charged, &work)?,
        Records::Unreadable => ProjectRecords::Unread(ProjectUnread::Damaged),
        Records::LeftOutUnder(limit) => ProjectRecords::LeftOutUnder(limit),
    };
    let is_unread = matches!(records, ProjectRecords::Unread(ProjectUnread::Damaged));
    Ok(if is_unread && !is_a_container {
        DirectoryRead {
            records: ProjectRecords::NotAProject,
            is_read_otherwise: false,
            is_damaged: false,
        }
    } else {
        DirectoryRead {
            records,
            is_read_otherwise: are_read_otherwise,
            is_damaged: is_unread || are_damaged,
        }
    })
}

fn records_of_a_project(
    bytes: Vec<u8>,
    charged: Vec<ChargedRoom>,
    work: &WorkMeter,
) -> Result<ProjectRecords, InputError> {
    let mut text = ProjectText::of(&bytes, Decoding::AsTheReference, work.clone());
    loop {
        let segment = text.next_segment();
        unless_the_work_ran_out(work)?;
        match segment {
            Ok(Some(_)) => {}
            Ok(None) => break,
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
        Listing::Whole(listing) => {
            pending.push_back(ModuleOutput::Part(matched_as_a_script(listing)));
        }
    }
    drawing_group_pictures(workbook, context, pending)
}

enum Listing {
    Whole(Rc<dyn ObjectBytes>),
    PastALimit,
    Damaged,
}

fn listing(
    workbook: &ChainedStream<'_>,
    context: &mut ModuleContext,
) -> Result<Listing, ModuleError> {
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
        ListingEnd::Whole => return Ok(Listing::Whole(production.finished())),
    };
    released_unfinished(production);
    Ok(listing)
}

pub const fn child(bytes: PartBytes<'_>) -> ModuleOutput<'_> {
    ModuleOutput::Part(part_found_by(FoundBy::TheReference, bytes))
}

pub fn child_owed<'o>(bytes: PartBytes<'o>, context: &ModuleContext) -> ModuleOutput<'o> {
    context
        .content_owed()
        .handed_on_as(part_found_by(FoundBy::TheReference, bytes))
}

const fn part_found_by(found_by: FoundBy, bytes: PartBytes<'_>) -> Part<'_> {
    Part {
        bytes,
        role: PartRole::Child {
            kind: None,
            found_by,
        },
    }
}

fn matched_as_a_script<'o>(text: Rc<dyn ObjectBytes>) -> Part<'o> {
    decoded_view(
        text,
        PartRole::View {
            matched_as: ObjectKind::Script,
        },
    )
}

pub fn matched_as_a_macro<'o>(source: Rc<dyn ObjectBytes>) -> Part<'o> {
    decoded_view(
        source,
        PartRole::ViewWithoutHashLookups {
            matched_as: ObjectKind::Ole2,
        },
    )
}

fn decoded_view<'o>(kept: Rc<dyn ObjectBytes>, role: PartRole) -> Part<'o> {
    Part {
        bytes: PartBytes::Decoded {
            kept,
            from: ReadFrom::BytesOtherPartsHold,
            ended: DecodingEnd::WhereTheFormatEndsIt,
        },
        role,
    }
}

pub fn found_by_debar_alone(output: ModuleOutput<'_>) -> ModuleOutput<'_> {
    match output {
        ModuleOutput::Part(part) => ModuleOutput::Part(as_extra_content(part)),
        ModuleOutput::Settling {
            owed,
            settlement: Settlement::Part(part),
        } => owed.handed_on_as(as_extra_content(part)),
        output => output,
    }
}

fn as_extra_content(Part { bytes, role }: Part<'_>) -> Part<'_> {
    let child = |kind| PartRole::Child {
        kind,
        found_by: FoundBy::DebarAlone,
    };
    Part {
        bytes,
        role: match role {
            PartRole::Child { kind, .. } | PartRole::ReadingOfOtherParts { kind } => child(kind),
            PartRole::View { matched_as } => child(Some(matched_as)),
            PartRole::NormalisedChild => child(None),
            PartRole::ViewWithoutHashLookups { matched_as }
            | PartRole::ViewFoundByDebarAlone { matched_as } => {
                PartRole::ViewFoundByDebarAlone { matched_as }
            }
        },
    }
}

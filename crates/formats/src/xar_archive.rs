mod as_the_reference_reads;
mod every_member;
mod extent;
mod heap;
mod numbers;
mod plain_form;
mod table_of_contents;
mod unpacked;
mod written_anew;

use std::collections::VecDeque;
use std::rc::Rc;

use debar_image::{EngineFeature, FoundBy, ObjectKind};
use debar_platform::input::{InputError, ObjectBytes};

use crate::accounts::{
    Accounts, AccountsForItself, AfterTheWindow, BytesInUse, ContentOwed, DecodingEnd, ReadFrom,
    StatesBytesInUse, WhereItLies,
};
use crate::beyond_the_reference::hand_on_beyond_the_reference;
use crate::byte_store::{StoreError, released_unfinished};
use crate::context::{LARGEST_OBJECT_LEFT_UNSCANNED, ModuleContext};
use crate::facts::LeftByASwitch;
use crate::formats::Format;
use crate::limits::Limit;
use crate::module::{
    FeatureSwitch, FormatModule, ModuleError, ModuleOutput, ObjectWindow, Part, PartBytes,
    PartRole, PartSource, Stage,
};
use crate::object::Object;
use crate::unpacking::{UnpackingEnd, name_the_end};
use crate::where_it_ends::WhereItEnds;
use crate::xar_archive::as_the_reference_reads::Subdocument;
use crate::xar_archive::extent::{Encoding, Extent};
use crate::xar_archive::heap::{BytesNotRead, BytesRead};
use crate::xar_archive::plain_form::is_in_plain_form;
use crate::xar_archive::table_of_contents::{Found, ReadBy, TableOfContents};
use crate::xar_archive::unpacked::{Unpacked, inflate, unpack_lzma};
use crate::xar_archive::written_anew::{LikeTheReference, PastAsciiInValues, write_anew};
use crate::xml::characters::Encoding as Characters;
use crate::xml::declaration::{DECLARATION_READ, Declared, declaration_in};
use crate::xml::transcoded::{InUtf8, Transcoded, TranscodedDocument, in_utf_8};

pub const FORMAT: Format = Format {
    name: "xar_archive",
    kinds: &CLAIMED_KINDS,
    found_inside: &[],
    opened_by: &[&XAR_ARCHIVES],
    ends: WhereItEnds::ItsModuleReadsOrNamesWhatFollows,
    marked_away_from_its_first_byte: None,
};

const CLAIMED_KINDS: [ObjectKind; 1] = [ObjectKind::Xar];
const HEADER_BYTES: usize = 28;
const LENGTH_OF_THE_HEADER: u64 = 28;
const LARGEST_HEADER: u64 = 256;
const READ_AT_ONCE_BY_THE_REFERENCE: u64 = 4096;
const LZMA_HEADER: u64 = 13;
const LARGEST_CHECKSUM_OR_KEY: u64 = 1024;
const SEQUENCE_OF_DER: u8 = 0x30;
const SMALLEST_LZMA_DICTIONARY_TRIED: u32 = 4096;
const UNITS_FOR_A_MEMBER: u64 = 40;
const UNITS_TO_SORT_A_WINDOW: u64 = 4;
const BYTES_LOOKED_AT_FOR_A_UNIT: u64 = 8;

pub struct XarArchives;

pub static XAR_ARCHIVES: XarArchives = XarArchives;

#[expect(
    clippy::unnecessary_wraps,
    reason = "the type of the switch asks for it"
)]
const fn left_unopened(_: &Object<'_>) -> Result<Option<LeftByASwitch>, InputError> {
    Ok(Some(LeftByASwitch::XarArchive))
}

impl FormatModule for XarArchives {
    fn kinds(&self) -> &[ObjectKind] {
        &CLAIMED_KINDS
    }

    fn stage(&self) -> Stage {
        Stage::BeforeOwnBytes
    }

    fn accounts_for_itself(&self) -> AccountsForItself<'_> {
        AccountsForItself::ByItsPartsAndItsBytesInUse(self)
    }

    fn feature_switch(&self) -> Option<FeatureSwitch> {
        Some(FeatureSwitch {
            feature: EngineFeature::ArchiveXar,
            left_unopened_when_off: left_unopened,
        })
    }

    fn open<'o>(
        &self,
        object: Object<'o>,
        context: &mut ModuleContext,
    ) -> Result<Box<dyn PartSource<'o> + 'o>, ModuleError> {
        Ok(Box::new(XarParts {
            read: BytesRead::within(context.regenerated_reading()),
            archive: object,
            step: Step::Header,
            ready: VecDeque::new(),
            after_a_stream: None,
            the_reference_stopped: false,
        }))
    }
}

impl StatesBytesInUse for XarArchives {
    fn bytes_in_use(
        &self,
        archive: &Object<'_>,
        _: &Accounts,
        each: &mut dyn FnMut(ObjectWindow) -> AfterTheWindow,
    ) -> Result<BytesInUse, InputError> {
        let _ = each(from_to(LENGTH_OF_THE_HEADER, archive.length()));
        Ok(BytesInUse::Stated)
    }
}

struct Table<'o> {
    contents: TableOfContents<'o>,
    kept: Rc<dyn ObjectBytes>,
    past_ascii: PastAsciiInValues,
    every_character_is_known: bool,
    heap: Heap,
}

#[derive(Debug, Clone, Copy)]
struct Heap {
    as_the_reference_reads_it_at: u64,
    at: u64,
}

enum Step<'o> {
    Header,
    Members(Box<Table<'o>>),
    BytesNotRead(BytesNotRead),
    Ended,
}

struct XarParts<'o> {
    archive: Object<'o>,
    step: Step<'o>,
    ready: VecDeque<ModuleOutput<'o>>,
    after_a_stream: Option<AfterAStream>,
    read: BytesRead,
    the_reference_stopped: bool,
}

#[derive(Debug, Clone, Copy)]
struct AfterAStream {
    left: ObjectWindow,
    accepted: Accepted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Handed {
    AllOfIt,
    ItsBytesAsTheyLie,
    Nothing,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Accepted {
    WholeStreams,
    StreamsCutShortAsWell,
}

impl Accepted {
    fn holds(self, ended: UnpackingEnd) -> bool {
        match self {
            Self::WholeStreams => {
                !matches!(ended, UnpackingEnd::Damaged | UnpackingEnd::InputRanOut)
            }
            Self::StreamsCutShortAsWell => ended != UnpackingEnd::Damaged,
        }
    }
}

impl<'o> PartSource<'o> for XarParts<'o> {
    fn next(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        loop {
            if let Some(output) = self.ready.pop_front() {
                return Ok(Some(output));
            }
            if let Some(AfterAStream { left, accepted }) = self.after_a_stream.take() {
                if !self.unpacked_on_trial(left, accepted, context)? {
                    self.bytes_as_they_lie(left, context)?;
                }
                continue;
            }
            self.step = match std::mem::replace(&mut self.step, Step::Ended) {
                Step::Header => self.table_of_contents(context)?,
                Step::Members(table) => self.next_member(table, context)?,
                Step::BytesNotRead(mut left) => match left.next_window() {
                    Some(window) => {
                        self.bytes_not_read(window, context)?;
                        Step::BytesNotRead(left)
                    }
                    None => Step::Ended,
                },
                Step::Ended => return Ok(None),
            };
        }
    }
}

impl<'o> XarParts<'o> {
    fn table_of_contents(&mut self, context: &mut ModuleContext) -> Result<Step<'o>, ModuleError> {
        let length = self.archive.length();
        if length < LENGTH_OF_THE_HEADER {
            context.reached_silently(Limit::DamagedStructure);
            return Ok(Step::Ended);
        }
        let mut header = [0; HEADER_BYTES];
        self.archive.read_at(0, &mut header)?;
        let [_, _, _, _, s0, s1, _, _, c0, c1, c2, c3, c4, c5, c6, c7, ..] = header;
        let at = u64::from(u16::from_be_bytes([s0, s1]));
        let declared = u64::from_be_bytes([c0, c1, c2, c3, c4, c5, c6, c7]);
        self.read.note(from_to(0, LENGTH_OF_THE_HEADER));
        if (LENGTH_OF_THE_HEADER..=LARGEST_HEADER).contains(&at) {
            self.bytes_as_they_lie(from_to(LENGTH_OF_THE_HEADER, at.min(length)), context)?;
        }
        let owed = context.content_owed();
        let most_written = context.room_to_decode();
        let mut production = context.produce()?;
        let window = from_to(at.min(length), length);
        let unpacked = inflate(&self.archive, window, most_written, production.as_mut())?;
        let written = production.length();
        if unpacked.ended == UnpackingEnd::PastTheMostWritten {
            context.charge_noting_any_refusal(written.saturating_add(1));
            released_unfinished(production);
            context.left_out_under(Limit::LargestFile).settles(owed);
            return Ok(Step::Ended);
        }
        let is_whole = unpacked.ended == UnpackingEnd::AsTheFormatEndsIt;
        if !is_whole || unpacked.read != declared {
            context.reached_silently(Limit::DamagedStructure);
        }
        if written == 0 {
            released_unfinished(production);
            context
                .left_out_under(Limit::DamagedStructure)
                .settles(owed);
            return self.everything_not_read(context);
        }
        let is_read_by_the_reference = is_whole
            && unpacked.read <= declared
            && at.checked_add(declared).is_some_and(|end| end <= length);
        let table = ObjectWindow {
            offset: at,
            length: unpacked.read,
        };
        let kept = production.finished();
        self.read.note(table);
        if is_read_by_the_reference {
            context.charge_noting_any_refusal(written);
            let part = decoded(Rc::clone(&kept), table, FoundBy::TheReference, context);
            self.ready.push_back(owed.handed_on_as(part));
        } else {
            not_compressed(owed);
            hand_on_beyond_the_reference(context, &mut self.ready, not_compressed, |beyond| {
                let kept = Rc::clone(&kept);
                Ok(Some(decoded(kept, table, FoundBy::DebarAlone, beyond)))
            })?;
        }
        self.the_reference_stopped = !is_read_by_the_reference;
        if !is_in_plain_form(&Object::kept(Rc::clone(&kept), context.work()))? {
            context.reached_silently(Limit::DamagedStructure);
        }
        let names_an_encoding = self.names_an_encoding(&kept)?;
        let (kept, transcoded) = self.in_characters_that_are_read(kept, context)?;
        let past_ascii = if transcoded.map_or(names_an_encoding, |read| read.names_an_encoding) {
            PastAsciiInValues::StandsForItself
        } else {
            PastAsciiInValues::IsWrittenAsANumber
        };
        Ok(Step::Members(Box::new(Table {
            contents: TableOfContents::new(
                Object::kept(Rc::clone(&kept), context.work()),
                transcoded,
                is_read_by_the_reference,
                context.regenerated_reading(),
            ),
            kept,
            past_ascii,
            every_character_is_known: transcoded
                .is_none_or(|read| read.encoding != Characters::HoldsAscii),
            heap: Heap {
                as_the_reference_reads_it_at: at.saturating_add(declared),
                at: table.end(),
            },
        })))
    }

    fn names_an_encoding(&self, table: &Rc<dyn ObjectBytes>) -> Result<bool, ModuleError> {
        let table = Object::kept(Rc::clone(table), self.archive.work());
        let read = usize::try_from(table.length())
            .map_or(DECLARATION_READ, |length| length.min(DECLARATION_READ));
        let mut starts = vec![0; read];
        table.read_at(0, &mut starts)?;
        Ok(match declaration_in(&starts, &self.archive.work())? {
            Declared::Understood(declaration) => declaration.names_an_encoding,
            Declared::NotUnderstood => false,
        })
    }

    fn in_characters_that_are_read(
        &self,
        table: Rc<dyn ObjectBytes>,
        context: &mut ModuleContext,
    ) -> Result<(Rc<dyn ObjectBytes>, Option<Transcoded>), ModuleError> {
        let as_written = Object::kept(Rc::clone(&table), self.archive.work());
        Ok(match in_utf_8(&as_written, context)? {
            InUtf8::Transcoded(TranscodedDocument {
                document,
                transcoded,
            }) => (document, Some(transcoded)),
            InUtf8::AsItLies(_) => (table, None),
        })
    }

    fn next_member(
        &mut self,
        mut table: Box<Table<'o>>,
        context: &mut ModuleContext,
    ) -> Result<Step<'o>, ModuleError> {
        let Some(found) = table.contents.next_found()? else {
            if table.contents.is_damaged() {
                context.reached_silently(Limit::DamagedStructure);
            }
            if table.contents.was_cut_short_for_want_of_room() {
                context.reached_silently(Limit::RegeneratedReadingMemory);
            }
            return self.everything_not_read(context);
        };
        self.archive
            .work()
            .charge_within_the_budget(UNITS_FOR_A_MEMBER)?;
        match found {
            Found::Subdocument {
                subdocument,
                read_by,
            } => self.subdocument(&table, subdocument, read_by, context)?,
            Found::OfTheArchiveItself(extent) => {
                self.checksum_or_signature(table.heap, extent, context)?;
            }
            Found::Member { extent, read_by } => {
                let handed = if read_by == ReadBy::DebarAlone || self.the_reference_stopped {
                    Handed::Nothing
                } else {
                    self.as_the_reference_hands_on(table.heap, extent, context)?
                };
                let lies_elsewhere = table.heap.at != table.heap.as_the_reference_reads_it_at;
                let handed = if lies_elsewhere {
                    Handed::Nothing
                } else {
                    handed
                };
                if handed != Handed::AllOfIt {
                    self.the_whole_member(table.heap, extent, handed, context)?;
                }
            }
        }
        Ok(Step::Members(table))
    }

    fn subdocument(
        &mut self,
        table: &Table<'o>,
        subdocument: Subdocument,
        read_by: ReadBy,
        context: &mut ModuleContext,
    ) -> Result<(), ModuleError> {
        let written = Object::kept(Rc::clone(&table.kept), context.work());
        if read_by != ReadBy::DebarAlone && !self.the_reference_stopped {
            let owed = context.content_owed();
            return match anew(&written, table, subdocument, context) {
                Ok(Some((kept, LikeTheReference::ToTheByte))) => {
                    let part = of_the_table(kept, FoundBy::TheReference);
                    self.ready.push_back(owed.handed_on_as(part));
                    Ok(())
                }
                Ok(Some((kept, LikeTheReference::Nearly))) => {
                    drop(owed);
                    hand_on_beyond_the_reference(context, &mut self.ready, not_compressed, |_| {
                        Ok(Some(of_the_table(kept, FoundBy::DebarAlone)))
                    })
                }
                Ok(None) => {
                    not_compressed(owed);
                    Ok(())
                }
                Err(ModuleError::Store(StoreError::Refused(limit))) => {
                    context.left_out_under(limit).settles(owed);
                    Ok(())
                }
                Err(error) => Err(error),
            };
        }
        hand_on_beyond_the_reference(context, &mut self.ready, not_compressed, |beyond| {
            let written = written.read_again_and_metered_by(beyond.work());
            Ok(anew(&written, table, subdocument, beyond)?
                .map(|(kept, _)| of_the_table(kept, FoundBy::DebarAlone)))
        })
    }

    fn as_the_reference_hands_on(
        &mut self,
        heap: Heap,
        extent: Extent,
        context: &mut ModuleContext,
    ) -> Result<Handed, ModuleError> {
        let length = self.archive.length();
        let at = heap
            .as_the_reference_reads_it_at
            .saturating_add(extent.offset);
        let left = length.saturating_sub(at);
        match extent.encoding {
            Encoding::Zlib => {
                let read_at_once = extent.length.min(READ_AT_ONCE_BY_THE_REFERENCE);
                let read = extent.length.div_ceil(read_at_once.max(1));
                let window = ObjectWindow {
                    offset: at,
                    length: read.saturating_mul(read_at_once).min(left),
                };
                if window.length == 0 {
                    return Ok(Handed::Nothing);
                }
                self.unpacked_as_the_reference_does(window, extent, context)
            }
            Encoding::LzmaAlone => {
                if left < LZMA_HEADER {
                    self.the_reference_stopped = true;
                    return Ok(Handed::Nothing);
                }
                let window = ObjectWindow {
                    offset: at,
                    length: extent.length.min(left),
                };
                self.unpacked_as_the_reference_does(window, extent, context)
            }
            Encoding::Stored | Encoding::Bzip2 | Encoding::Xz | Encoding::Unknown => {
                if left == 0 || extent.length == 0 {
                    self.the_reference_stopped = true;
                    return Ok(Handed::Nothing);
                }
                let present = extent.length.min(left);
                let window = ObjectWindow {
                    offset: at,
                    length: present.min(context.largest_file().unwrap_or(u64::MAX)),
                };
                let owed = context.content_owed();
                if window.length < present {
                    context.reached_silently(Limit::LargestFile);
                }
                self.read.note(ObjectWindow {
                    offset: at,
                    length: present,
                });
                self.ready
                    .push_back(owed.handed_on_as(as_it_lies(window, FoundBy::TheReference)));
                Ok(Handed::ItsBytesAsTheyLie)
            }
        }
    }

    fn unpacked_as_the_reference_does(
        &mut self,
        window: ObjectWindow,
        extent: Extent,
        context: &mut ModuleContext,
    ) -> Result<Handed, ModuleError> {
        let owed = context.content_owed();
        let most_written = context.room_to_decode();
        let mut production = context.produce()?;
        let unpacked = if extent.encoding == Encoding::Zlib {
            inflate(&self.archive, window, most_written, production.as_mut()).map(Some)
        } else {
            unpack_lzma(
                &self.archive,
                window,
                most_written,
                context.decoder_memory(),
                production.as_mut(),
            )
        };
        let unpacked = match unpacked {
            Err(ModuleError::Store(StoreError::Refused(limit))) => {
                released_unfinished(production);
                context.left_out_under(limit).settles(owed);
                return Ok(Handed::Nothing);
            }
            unpacked => unpacked?,
        };
        let written = production.length();
        let Some(unpacked) =
            unpacked.filter(|unpacked| written > 0 && unpacked.ended != UnpackingEnd::Damaged)
        else {
            released_unfinished(production);
            if extent.size == Some(0) {
                not_compressed(owed);
            } else {
                context
                    .left_out_under(Limit::DamagedStructure)
                    .settles(owed);
            }
            return Ok(Handed::Nothing);
        };
        name_the_end(unpacked.ended, context);
        context.charge_noting_any_refusal(written.saturating_add(u64::from(
            unpacked.ended == UnpackingEnd::PastTheMostWritten,
        )));
        let lies = self.noted(window, unpacked);
        self.ready.push_back(owed.handed_on_as(decoded(
            production.finished(),
            lies,
            FoundBy::TheReference,
            context,
        )));
        Ok(Handed::AllOfIt)
    }

    fn noted(&mut self, window: ObjectWindow, unpacked: Unpacked) -> ObjectWindow {
        let left = window.length.saturating_sub(unpacked.read);
        let read = ObjectWindow {
            offset: window.offset,
            length: if left <= LARGEST_OBJECT_LEFT_UNSCANNED {
                window.length
            } else {
                unpacked.read
            },
        };
        self.read.note(read);
        read
    }

    fn the_whole_member(
        &mut self,
        heap: Heap,
        extent: Extent,
        handed: Handed,
        context: &mut ModuleContext,
    ) -> Result<(), ModuleError> {
        let length = self.archive.length();
        let at = heap.at.saturating_add(extent.offset);
        let window = from_to(at.min(length), at.saturating_add(extent.length).min(length));
        if window.length < extent.length {
            context.reached_silently(Limit::DamagedStructure);
        }
        if window.length <= LARGEST_OBJECT_LEFT_UNSCANNED {
            if handed != Handed::ItsBytesAsTheyLie {
                self.bytes_as_they_lie(window, context)?;
            }
            return Ok(());
        }
        if matches!(extent.encoding, Encoding::Zlib | Encoding::LzmaAlone)
            && self.unpacked_beyond(window, extent.encoding, context)?
        {
            return Ok(());
        }
        if handed != Handed::ItsBytesAsTheyLie {
            self.bytes_as_they_lie(window, context)?;
        }
        let is_as_it_says = match extent.encoding {
            Encoding::Zlib | Encoding::LzmaAlone => extent.size == Some(0),
            Encoding::Bzip2 => self.starts_with(window, b"BZh")?,
            Encoding::Xz => self.starts_with(window, b"\xfd7zXZ\0")?,
            Encoding::Stored => extent.size.is_none_or(|size| size == extent.length),
            Encoding::Unknown => {
                self.starts_with(window, b"BZh")?
                    || self.starts_with(window, b"\xfd7zXZ\0")?
                    || extent.size == Some(extent.length)
            }
        };
        let accepted = if is_as_it_says {
            Accepted::WholeStreams
        } else {
            Accepted::StreamsCutShortAsWell
        };
        if self.unpacked_on_trial(window, accepted, context)? || is_as_it_says {
            return Ok(());
        }
        let limit = if extent.encoding == Encoding::Unknown {
            Limit::UndecodedCompression
        } else {
            Limit::DamagedStructure
        };
        context.reached_silently(limit);
        Ok(())
    }

    fn checksum_or_signature(
        &mut self,
        heap: Heap,
        extent: Extent,
        context: &mut ModuleContext,
    ) -> Result<(), ModuleError> {
        let length = self.archive.length();
        let at = heap.at.saturating_add(extent.offset);
        let window = from_to(at.min(length), at.saturating_add(extent.length).min(length));
        let is_what_it_says = window.length == extent.length
            && (extent.length <= LARGEST_CHECKSUM_OR_KEY
                || self.starts_with(window, &[SEQUENCE_OF_DER])?);
        if is_what_it_says {
            self.bytes_as_they_lie(window, context)?;
            self.unpacked_on_trial(window, Accepted::WholeStreams, context)?;
        }
        Ok(())
    }

    fn everything_not_read(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Step<'o>, ModuleError> {
        let read = std::mem::replace(
            &mut self.read,
            BytesRead::within(context.regenerated_reading()),
        );
        if read.some_were_left_out {
            context.reached_beyond_the_reference(Limit::RegeneratedReadingMemory);
            return Ok(Step::Ended);
        }
        let windows = u64::try_from(read.count()).unwrap_or(u64::MAX);
        let units_for_one =
            UNITS_TO_SORT_A_WINDOW.saturating_mul(u64::from(windows.max(1).ilog2()).max(1));
        self.archive
            .work()
            .charge_within_the_budget(windows.saturating_mul(units_for_one))?;
        Ok(Step::BytesNotRead(read.between(0, self.archive.length())))
    }

    fn bytes_not_read(
        &mut self,
        window: ObjectWindow,
        context: &mut ModuleContext,
    ) -> Result<(), ModuleError> {
        if self.holds_only_zeros(window)? {
            return Ok(());
        }
        let follows_all_that_is_read = window.end() == self.archive.length();
        if !follows_all_that_is_read {
            context.reached_silently(Limit::DamagedStructure);
        }
        self.bytes_as_they_lie(window, context)?;
        self.unpacked_on_trial(window, Accepted::StreamsCutShortAsWell, context)
            .map(|_| ())
    }

    fn holds_only_zeros(&self, window: ObjectWindow) -> Result<bool, ModuleError> {
        let mut piece = Vec::new();
        let mut at = window.offset;
        while at < window.end() {
            let length = window
                .end()
                .saturating_sub(at)
                .min(READ_AT_ONCE_BY_THE_REFERENCE);
            self.archive
                .work()
                .charge_within_the_budget(length.div_ceil(BYTES_LOOKED_AT_FOR_A_UNIT))?;
            piece.resize(usize::try_from(length).unwrap_or(0), 0);
            self.archive.read_at(at, &mut piece)?;
            if piece.iter().any(|byte| *byte != 0) {
                return Ok(false);
            }
            at = at.saturating_add(length);
        }
        Ok(true)
    }

    fn bytes_as_they_lie(
        &mut self,
        window: ObjectWindow,
        context: &mut ModuleContext,
    ) -> Result<(), ModuleError> {
        self.read.note(window);
        if window.length == 0 {
            return Ok(());
        }
        hand_on_beyond_the_reference(context, &mut self.ready, not_compressed, |_| {
            Ok(Some(as_it_lies(window, FoundBy::DebarAlone)))
        })
    }

    fn unpacked_on_trial(
        &mut self,
        window: ObjectWindow,
        accepted: Accepted,
        context: &mut ModuleContext,
    ) -> Result<bool, ModuleError> {
        let Some(encoding) = self.may_be_packed(window)? else {
            return Ok(false);
        };
        let read = self.whole_stream_beyond(window, encoding, accepted, context)?;
        self.after_a_stream = read.map(|read| AfterAStream {
            left: from_to(window.offset.saturating_add(read), window.end()),
            accepted,
        });
        Ok(read.is_some())
    }

    fn may_be_packed(&self, window: ObjectWindow) -> Result<Option<Encoding>, ModuleError> {
        let mut start = [0; 6];
        if window.length <= LARGEST_OBJECT_LEFT_UNSCANNED {
            return Ok(None);
        }
        self.archive
            .work()
            .charge_within_the_budget(UNITS_FOR_A_MEMBER)?;
        self.archive.read_at(window.offset, &mut start)?;
        let [first, second, rest @ ..] = start;
        let [d1, d2, d3, _] = rest;
        let is_zlib = first & 0x0f == 8
            && first >> 4 <= 7
            && u16::from_be_bytes([first, second]).is_multiple_of(31);
        let dictionary = u32::from_le_bytes([second, d1, d2, d3]);
        let is_lzma = first == 0x5d && dictionary >= SMALLEST_LZMA_DICTIONARY_TRIED;
        Ok(if is_zlib {
            Some(Encoding::Zlib)
        } else if is_lzma {
            Some(Encoding::LzmaAlone)
        } else {
            None
        })
    }

    fn starts_with(&self, window: ObjectWindow, wanted: &[u8]) -> Result<bool, ModuleError> {
        let mut start = [0; 6];
        let Some(start) = start.get_mut(..wanted.len()) else {
            return Ok(false);
        };
        if window.length < wanted.length() {
            return Ok(false);
        }
        self.archive.read_at(window.offset, start)?;
        Ok(start == wanted)
    }

    fn unpacked_beyond(
        &mut self,
        window: ObjectWindow,
        encoding: Encoding,
        context: &mut ModuleContext,
    ) -> Result<bool, ModuleError> {
        let mut read = None;
        let archive = self.archive.clone();
        hand_on_beyond_the_reference(context, &mut self.ready, not_compressed, |beyond| {
            let Some((kept, unpacked)) = unpacked_whole(&archive, window, encoding, beyond)? else {
                return Ok(None);
            };
            name_the_end(unpacked.ended, beyond);
            read = Some(unpacked);
            let lies = ObjectWindow {
                offset: window.offset,
                length: unpacked.read,
            };
            Ok(Some(decoded(kept, lies, FoundBy::DebarAlone, beyond)))
        })?;
        Ok(read.is_some_and(|unpacked| {
            self.noted(window, unpacked);
            true
        }))
    }

    fn whole_stream_beyond(
        &mut self,
        window: ObjectWindow,
        encoding: Encoding,
        accepted: Accepted,
        context: &mut ModuleContext,
    ) -> Result<Option<u64>, ModuleError> {
        let mut read = None;
        let archive = self.archive.clone();
        hand_on_beyond_the_reference(context, &mut self.ready, not_compressed, |beyond| {
            let Some((kept, unpacked)) = unpacked_whole(&archive, window, encoding, beyond)?
                .filter(|(_, unpacked)| accepted.holds(unpacked.ended))
            else {
                return Ok(None);
            };
            name_the_end(unpacked.ended, beyond);
            read = Some(unpacked.read);
            Ok(Some(Part {
                bytes: PartBytes::Decoded {
                    kept,
                    from: ReadFrom::BytesOtherPartsHold,
                    ended: DecodingEnd::WhereTheFormatEndsIt,
                },
                role: found_by_role(FoundBy::DebarAlone),
            }))
        })?;
        Ok(read)
    }
}

type WrittenAnew = (Rc<dyn ObjectBytes>, LikeTheReference);

fn anew(
    written: &Object<'_>,
    table: &Table<'_>,
    subdocument: Subdocument,
    context: &ModuleContext,
) -> Result<Option<WrittenAnew>, ModuleError> {
    let mut production = context.produce()?;
    let likeness = write_anew(
        written,
        subdocument.window,
        table.past_ascii,
        production.as_mut(),
    )?;
    let is_exact = likeness == LikeTheReference::ToTheByte
        && !subdocument.may_be_written_otherwise
        && table.every_character_is_known;
    if is_exact && production.length() <= LARGEST_OBJECT_LEFT_UNSCANNED {
        released_unfinished(production);
        return Ok(None);
    }
    Ok(Some((
        production.finished(),
        if is_exact {
            LikeTheReference::ToTheByte
        } else {
            LikeTheReference::Nearly
        },
    )))
}

fn of_the_table<'o>(kept: Rc<dyn ObjectBytes>, found_by: FoundBy) -> Part<'o> {
    Part {
        bytes: PartBytes::Decoded {
            kept,
            from: ReadFrom::BytesOtherPartsHold,
            ended: DecodingEnd::WhereTheFormatEndsIt,
        },
        role: found_by_role(found_by),
    }
}

type UnpackedAndKept = (Rc<dyn ObjectBytes>, Unpacked);

fn unpacked_whole(
    archive: &Object<'_>,
    window: ObjectWindow,
    encoding: Encoding,
    beyond: &ModuleContext,
) -> Result<Option<UnpackedAndKept>, ModuleError> {
    let archive = archive.clone().read_again_and_metered_by(beyond.work());
    let most_written = beyond.largest_file();
    let mut production = beyond.produce()?;
    let unpacked = if encoding == Encoding::Zlib {
        Some(inflate(
            &archive,
            window,
            most_written,
            production.as_mut(),
        )?)
    } else {
        unpack_lzma(
            &archive,
            window,
            most_written,
            beyond.decoder_memory(),
            production.as_mut(),
        )?
    };
    if production.length() == 0 {
        released_unfinished(production);
        return Ok(None);
    }
    let Some(unpacked) = unpacked else {
        released_unfinished(production);
        return Ok(None);
    };
    Ok(Some((production.finished(), unpacked)))
}

fn not_compressed(owed: ContentOwed) {
    owed.was_never_of_this_format(
        "content of a XAR archive that the supported format does not hold",
    );
}

const fn from_to(from: u64, to: u64) -> ObjectWindow {
    ObjectWindow {
        offset: from,
        length: to.saturating_sub(from),
    }
}

const fn as_it_lies<'o>(window: ObjectWindow, found_by: FoundBy) -> Part<'o> {
    Part {
        bytes: PartBytes::Window {
            offset: window.offset,
            length: window.length,
        },
        role: found_by_role(found_by),
    }
}

fn decoded<'o>(
    kept: Rc<dyn ObjectBytes>,
    window: ObjectWindow,
    found_by: FoundBy,
    context: &ModuleContext,
) -> Part<'o> {
    let mut lies = WhereItLies::noted_in(context.accounts());
    lies.read_on_from(window);
    Part {
        bytes: PartBytes::Decoded {
            kept,
            from: ReadFrom::TheObject(Box::new(lies)),
            ended: DecodingEnd::WhereTheFormatEndsIt,
        },
        role: found_by_role(found_by),
    }
}

const fn found_by_role(found_by: FoundBy) -> PartRole {
    PartRole::Child {
        kind: None,
        found_by,
    }
}

use std::collections::VecDeque;
use std::rc::Rc;

use debar_image::{FoundBy, ObjectKind};
use debar_platform::input::{InputError, ObjectBytes};

use crate::accounts::{DecodingEnd, ReadFrom, WhereItLies};
use crate::byte_store::StoreError;
use crate::context::ModuleContext;
use crate::encoded_lines::blocks_handed_on::BlocksHandedOn;
use crate::encoded_lines::decoded_text::{DecodedLast, DecodedText};
use crate::encoded_lines::decoding::{Decoding, EncodedLines};
use crate::encoded_lines::encoded_blocks::{BlockEnded, BlockSearch, EncodedBlock, starts_a_block};
use crate::encoded_lines::line_decoding::characters_past_a_uuencoded_line;
use crate::encoded_lines::lines::{LineReader, RawLine, Reading, charge_work_on};
use crate::encoded_text::{
    CHECKSUM_AND_PADDING_CHARACTERS, EncodedDataInAText, EncodedText,
    characters_before_a_quoted_line,
};
use crate::facts::{Fact, Unsupported};
use crate::held_bytes::BoundedMemory;
use crate::limits::Limit;
use crate::lines_read::Decoded;
use crate::module::{ModuleError, ModuleOutput, ObjectWindow, Part, PartBytes, PartRole};
use crate::object::Object;
use crate::uuencoded_files::blocks_announced_otherwise::announces_a_block_otherwise;
use crate::uuencoded_files::data_a_line_shows::shows_encoded_data;
use crate::uuencoded_files::end::end_of_the_blocks;
use crate::uuencoded_files::first_block::ReadAlready;
use crate::uuencoded_files::one_byte_a_character::OneByteACharacter;
use crate::uuencoded_files::other_content_a_line_holds::{
    holds_bytes_no_text_holds, starts_a_document,
};
use crate::uuencoded_files::prefixed_blocks::{EndedBehindAPrefix, PrefixedBlocks};
use crate::uuencoded_files::what_was_left::WhatWasLeft;

const UTF_8_MARK: &[u8] = b"\xef\xbb\xbf";
const START_OF_A_BLOCK: &[u8] = b"begin";
const WORK_OF_LOOKING_FOR_BLOCKS_IN_A_LINE_IN_BYTES: usize = 48;
const WORK_OF_A_BLOCK_IN_BYTES: usize = 1024;
const BYTES_WRITTEN_TOGETHER: usize = 8 * 1024;

enum Found {
    Lines(EncodedLines),
    DataNotDecoded,
}

struct Characters {
    first_at: u64,
    bytes_each: u64,
}

impl Characters {
    const fn place_of(&self, character: u64) -> u64 {
        self.first_at
            .saturating_add(character.saturating_mul(self.bytes_each))
    }
}

#[derive(Default)]
struct LineBefore {
    goes_on: bool,
    is_all_quotes: bool,
    ended_by_a_lone_return: bool,
}

pub struct EveryBlock<'o> {
    text: Object<'o>,
    characters: Characters,
    recognised: EncodedDataInAText<'o>,
    lines: LineReader<'o>,
    read_already: ReadAlready,
    start_passed_over: Option<u64>,
    search: BlockSearch,
    prefixed: Option<PrefixedBlocks>,
    line_before: LineBefore,
    read_by_another_walk: Option<OneByteACharacter<'o>>,
    other_content_is_looked_for_up_to: u64,
    shown_and_not_met: Option<u64>,
    is_made_again_as_it_is_read: bool,
    each_reading_is_wanted: bool,
    decoded_last: Option<Rc<DecodedLast>>,
    decoded_before: Option<Rc<dyn ObjectBytes>>,
    found: VecDeque<Found>,
    left: WhatWasLeft,
    finished: bool,
}

impl<'o> EveryBlock<'o> {
    pub fn of_one_byte_a_character(
        text: &Object<'o>,
        read_already: ReadAlready,
        context: &ModuleContext,
    ) -> Result<Option<Self>, InputError> {
        let Some(beyond) = context.beyond_the_reference() else {
            return Ok(None);
        };
        let text = text.clone().read_again_and_metered_by(beyond.work());
        let wide = OneByteACharacter::of_a_text_typed(&text, kind_of_the_text(context))?;
        let characters = Characters {
            first_at: 0,
            bytes_each: 1,
        };
        let left = WhatWasLeft {
            the_text_shows_data: context.blocks_handed_on().is_some(),
            ..WhatWasLeft::default()
        };
        let told_end = if kind_of_the_text(context) == ObjectKind::Uuencoded {
            end_of_the_blocks(&text, &BoundedMemory::bounded_by(None))?.pop()
        } else {
            None
        };
        let other_content_is_looked_for_up_to = match (&wide, told_end) {
            (Some(_), _) => 0,
            (None, Some(end)) => end,
            (None, None) => u64::MAX,
        };
        Ok(Some(Self {
            read_by_another_walk: wide,
            other_content_is_looked_for_up_to,
            each_reading_is_wanted: each_reading_is_wanted(context),
            ..Self::of(text.clone(), text, characters, read_already, left)
        }))
    }

    pub fn of_two_bytes_a_character(
        text: &Object<'o>,
        left: WhatWasLeft,
        context: &ModuleContext,
    ) -> Result<Option<Self>, InputError> {
        let Some(beyond) = context.beyond_the_reference() else {
            return Ok(None);
        };
        let written = text.clone().read_again_and_metered_by(beyond.work());
        let wide = OneByteACharacter::of_a_text_typed(&written, kind_of_the_text(context))?;
        Ok(wide.map(|wide| {
            let characters = Characters {
                first_at: wide.starts_at(),
                bytes_each: 2,
            };
            let text = Object::kept(Rc::new(wide), beyond.work());
            Self {
                each_reading_is_wanted: each_reading_is_wanted(context),
                ..Self::of(text, written, characters, ReadAlready::Nothing, left)
            }
        }))
    }

    fn of(
        text: Object<'o>,
        written: Object<'o>,
        characters: Characters,
        read_already: ReadAlready,
        left: WhatWasLeft,
    ) -> Self {
        let (from, start_passed_over) = match read_already {
            ReadAlready::AWholeBlock { up_to } => (up_to, Some(0)),
            ReadAlready::Nothing | ReadAlready::Lines { .. } => (0, None),
        };
        Self {
            lines: LineReader::new(&text, from, text.length(), Reading::Again),
            text,
            characters,
            is_made_again_as_it_is_read: written.is_regenerated(),
            each_reading_is_wanted: false,
            recognised: EncodedDataInAText::new(written).in_a_shell_archive_too(),
            read_already,
            start_passed_over,
            search: BlockSearch::default(),
            prefixed: None,
            line_before: LineBefore::default(),
            read_by_another_walk: None,
            other_content_is_looked_for_up_to: u64::MAX,
            shown_and_not_met: None,
            decoded_last: None,
            decoded_before: None,
            found: VecDeque::new(),
            left,
            finished: false,
        }
    }

    pub fn after_one_decoded_to(self, content: Option<Rc<dyn ObjectBytes>>) -> Self {
        Self {
            decoded_before: content,
            ..self
        }
    }

    pub const fn what_was_left(&self) -> WhatWasLeft {
        self.left
    }

    pub fn next(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        let Some(mut beyond) = context.beyond_the_reference() else {
            return Ok(None);
        };
        let owed = beyond.content_owed();
        let limit = match self.next_found(&mut beyond) {
            Ok(None) => {
                owed.was_never_of_this_format("every line was read");
                context.name_what_was_left_out_of(beyond);
                return Ok(None);
            }
            Ok(Some(Next::Part(part))) => {
                context.name_what_was_left_out_of(beyond);
                return Ok(Some(owed.handed_on_as(part)));
            }
            Ok(Some(Next::DataNotDecoded)) => {
                context.name_what_was_left_out_of(beyond);
                return Ok(Some(
                    owed.named_by(Fact::Unsupported(Unsupported::UuencodedText)),
                ));
            }
            Err(ModuleError::Store(StoreError::Refused(limit))) => limit,
            Err(ModuleError::Input(InputError::WorkSpent)) if !context.scan_stopped() => {
                Limit::AddedScanTime
            }
            Err(error) => return Err(error),
        };
        self.finished = true;
        self.found.clear();
        beyond.left_out_under(limit).settles(owed);
        context.name_what_was_left_out_of(beyond);
        Ok(None)
    }

    fn next_found(&mut self, beyond: &mut ModuleContext) -> Result<Option<Next<'o>>, ModuleError> {
        loop {
            match self.found.pop_front() {
                Some(Found::Lines(lines)) => {
                    if let Some(part) = self.decoded(lines, beyond)? {
                        if let Some(blocks) = beyond.blocks_handed_on() {
                            blocks.note(lines);
                        }
                        return Ok(Some(Next::Part(part)));
                    }
                }
                Some(Found::DataNotDecoded) => return Ok(Some(Next::DataNotDecoded)),
                None if self.finished => return Ok(None),
                None => self.look_at_the_next_line(beyond)?,
            }
        }
    }

    fn look_at_the_next_line(&mut self, beyond: &mut ModuleContext) -> Result<(), InputError> {
        if let Some(mark_at) = self.start_passed_over.take() {
            self.data_is_shown_at(mark_at)?;
        }
        if let Some(content) = self.decoded_before.take() {
            self.look_for_blocks_announced_otherwise_in(content)?;
        }
        let Some(line) = self.lines.next_line()? else {
            self.finished = true;
            return self.end(beyond);
        };
        charge_work_on(
            &self.text,
            WORK_OF_LOOKING_FOR_BLOCKS_IN_A_LINE_IN_BYTES.saturating_add(line.text.len()),
        )?;
        if std::mem::replace(&mut self.line_before.goes_on, line.cut) {
            return self.look_at_more_of_a_line(&line);
        }
        self.look_for_characters_no_decoder_takes(&line)?;
        self.search.next(&line, line.after(), false, false);
        for ended in self.search.take_ended() {
            self.block_ended(ended, 0, true)?;
        }
        let mut was_read = self.search.a_block_took_the_line()
            && !self.the_block_open_is_read_by_another_walk()?;
        if let Some(mut prefixed) = self.prefixed.take() {
            let ended = prefixed.next(&line);
            let went_on = ended.prefix_went_on;
            was_read |= went_on && prefixed.took_the_line();
            self.blocks_ended_behind_a_prefix(ended, &prefixed)?;
            self.prefixed = went_on.then_some(prefixed);
        }
        self.account_for(&line, was_read)?;
        self.look_for_a_start(&line)
    }

    fn look_at_more_of_a_line(&mut self, line: &RawLine) -> Result<(), InputError> {
        self.search.goes_on(line);
        if let Some(prefixed) = &mut self.prefixed {
            prefixed.goes_on(line);
        }
        self.left.data_was_not_decoded |= !self.search.a_block_took_the_line()
            && line.start < self.other_content_is_looked_for_up_to
            && holds_bytes_no_text_holds(&line.text);
        if !self.line_before.is_all_quotes {
            return Ok(());
        }
        let quoted = characters_before_a_quoted_line(&line.text);
        self.line_before.is_all_quotes = quoted == line.text.len();
        if !self.line_before.is_all_quotes && self.data_is_shown_at(self.place_in(line, quoted))? {
            self.left.data_was_not_decoded = true;
        }
        Ok(())
    }

    fn look_for_characters_no_decoder_takes(&mut self, line: &RawLine) -> Result<(), InputError> {
        let data = if self.search.a_uuencoded_block_is_open() {
            Some(line.text.as_slice())
        } else {
            self.prefixed
                .as_ref()
                .and_then(|prefixed| prefixed.data_of(line))
        };
        let are_passed_over = data.is_some_and(|data| {
            u64::try_from(characters_past_a_uuencoded_line(data))
                .is_ok_and(|past| past > CHECKSUM_AND_PADDING_CHARACTERS)
        });
        if are_passed_over && !self.another_walk_reads_the_line_at(line.start)? {
            self.left.data_was_not_decoded = true;
        }
        Ok(())
    }

    fn account_for(&mut self, line: &RawLine, was_read: bool) -> Result<(), InputError> {
        let after_a_lone_return = std::mem::replace(
            &mut self.line_before.ended_by_a_lone_return,
            line.ended_by == b"\r",
        );
        let read_with_the_first_block = match self.read_already {
            ReadAlready::Lines { from, to } => {
                line.start >= from
                    && line.after() <= to
                    && !after_a_lone_return
                    && !line.cut
                    && !line.is_not_kept_as_written()
            }
            ReadAlready::Nothing | ReadAlready::AWholeBlock { .. } => false,
        };
        if self.another_walk_reads_the_line_at(line.start)? {
            return Ok(());
        }
        self.left.a_block_is_damaged |= line.leaves_bytes_out() && self.search.any_block_is_open();
        let holds_other_content = line.start < self.other_content_is_looked_for_up_to
            && (holds_bytes_no_text_holds(&line.text) || starts_a_document(&line.text));
        let shows_data = shows_encoded_data(&line.text) && !starts_a_block(&line.text);
        self.left.data_was_not_decoded |=
            !was_read && !read_with_the_first_block && (shows_data || holds_other_content);
        Ok(())
    }

    fn end(&mut self, beyond: &mut ModuleContext) -> Result<(), InputError> {
        let end = self.text.length();
        self.search.end(end);
        for ended in self.search.take_ended() {
            self.block_ended(ended, 0, true)?;
        }
        if let Some(mut prefixed) = self.prefixed.take() {
            let ended = prefixed.end(end);
            self.blocks_ended_behind_a_prefix(ended, &prefixed)?;
        }
        self.left.data_was_not_decoded |= self.shown_and_not_met.is_some();
        if self.read_by_another_walk.is_none() {
            self.left.names_its_damage(beyond);
            if self.left.is_data_no_decoder_takes() {
                self.found.push_back(Found::DataNotDecoded);
            }
        }
        Ok(())
    }

    fn look_for_a_start(&mut self, line: &RawLine) -> Result<(), InputError> {
        let text = line.text.as_slice();
        let (marked, unmarked) = match text.strip_prefix(UTF_8_MARK) {
            Some(unmarked) if line.start == 0 => (UTF_8_MARK.len(), unmarked),
            _ => (0, text),
        };
        let prefix = characters_before_a_quoted_line(unmarked);
        let (before, start) = unmarked.split_at_checked(prefix).unwrap_or_default();
        self.line_before.is_all_quotes = line.cut && start.is_empty();
        if !start.starts_with(START_OF_A_BLOCK)
            || !self.data_is_shown_at(self.place_in(line, marked.saturating_add(prefix)))?
            || self.another_walk_reads_the_line_at(line.start)?
        {
            return Ok(());
        }
        self.left.data_was_not_decoded |= self.shown_and_not_met.is_some();
        self.shown_and_not_met = Some(line.start);
        if prefix > 0 {
            self.prefixed = Some(PrefixedBlocks::starting_with(before, line));
        }
        Ok(())
    }

    fn data_is_shown_at(&mut self, mark_at: u64) -> Result<bool, InputError> {
        let is_shown = self.recognised.starts_at(EncodedText::Uuencoded, mark_at)?;
        self.left.the_text_shows_data |= is_shown;
        Ok(is_shown)
    }

    fn place_in(&self, line: &RawLine, characters: usize) -> u64 {
        let ahead = u64::try_from(characters).unwrap_or(u64::MAX);
        self.characters.place_of(line.start.saturating_add(ahead))
    }

    fn blocks_ended_behind_a_prefix(
        &mut self,
        behind: EndedBehindAPrefix,
        blocks: &PrefixedBlocks,
    ) -> Result<(), InputError> {
        for ended in behind.ended {
            self.block_ended(
                ended,
                blocks.characters_before_each_line(),
                behind.prefix_went_on,
            )?;
        }
        Ok(())
    }

    fn block_ended(
        &mut self,
        ended: BlockEnded,
        characters_before_each: usize,
        ended_by_a_line: bool,
    ) -> Result<(), InputError> {
        let (announced_at, block, damaged) = match ended {
            BlockEnded::BinhexFile { .. }
            | BlockEnded::EncryptedText
            | BlockEnded::QuotedTextNotDecoded => return Ok(()),
            BlockEnded::Damaged { announced_at } => (announced_at, None, true),
            BlockEnded::Block { block, damaged } => (block.announced_at, Some(block), damaged),
        };
        if self.another_walk_reads_the_line_at(announced_at)? {
            return Ok(());
        }
        if self.shown_and_not_met == Some(announced_at) {
            self.shown_and_not_met = None;
        }
        let is_cut_short = block.is_some_and(|block| {
            block.decoded == Decoded::Uuencoded
                && (!ended_by_a_line || block.to >= self.text.length())
        });
        self.left.a_block_is_damaged |= damaged || is_cut_short;
        if let Some(block) = block {
            self.lines_found(block, characters_before_each);
        }
        Ok(())
    }

    fn another_walk_reads_the_line_at(&self, at: u64) -> Result<bool, InputError> {
        self.read_by_another_walk
            .as_ref()
            .map_or(Ok(false), |wide| {
                wide.has_characters_where_a_line_starts(at)
            })
    }

    fn the_block_open_is_read_by_another_walk(&self) -> Result<bool, InputError> {
        self.search
            .last_announced_of_those_open()
            .map_or(Ok(false), |at| self.another_walk_reads_the_line_at(at))
    }

    fn lines_found(&mut self, block: EncodedBlock, characters_before_each: usize) {
        let was_read = self.read_already
            == ReadAlready::Lines {
                from: block.from,
                to: block.to,
            };
        if was_read && !block.has_another_reading {
            return;
        }
        self.left.data_was_not_decoded |=
            block.goes_on_after_padding || block.goes_on_within_a_group;
        let as_it_starts = EncodedLines {
            from: block.from,
            to: block.to,
            decoded: block.decoded,
            characters_before_each,
        };
        if !block.goes_on_after_padding || self.each_reading_is_wanted {
            self.found.push_back(Found::Lines(as_it_starts));
        }
        if block.goes_on_after_padding {
            self.found.push_back(Found::Lines(EncodedLines {
                decoded: Decoded::Base64StartedAgainAfterPadding,
                ..as_it_starts
            }));
        }
    }

    fn decoded(
        &mut self,
        lines: EncodedLines,
        beyond: &ModuleContext,
    ) -> Result<Option<Part<'o>>, ModuleError> {
        if let Some(limit) = beyond.no_place_beyond_the_reference() {
            return Err(ModuleError::Store(StoreError::Refused(limit)));
        }
        charge_work_on(&self.text, WORK_OF_A_BLOCK_IN_BYTES)?;
        let bytes = if self.is_made_again_as_it_is_read {
            self.kept_whole(lines, beyond)?
        } else {
            self.made_again_as_it_is_read(lines, beyond)?
        };
        Ok((bytes.length() > 0).then_some(Part {
            bytes,
            role: PartRole::Child {
                kind: None,
                found_by: FoundBy::DebarAlone,
            },
        }))
    }

    fn look_for_blocks_announced_otherwise_in(
        &mut self,
        content: Rc<dyn ObjectBytes + 'o>,
    ) -> Result<(), InputError> {
        if !self.left.data_was_not_decoded {
            let content = Object::kept(content, self.text.work());
            self.left.data_was_not_decoded = announces_a_block_otherwise(&content)?;
        }
        Ok(())
    }

    fn kept_whole(
        &mut self,
        lines: EncodedLines,
        beyond: &ModuleContext,
    ) -> Result<PartBytes<'o>, ModuleError> {
        let mut production = beyond.produce()?;
        let mut decoding = Decoding::of(&self.text, lines);
        let mut piece = Vec::new();
        while decoding.next_line(&mut piece)? {
            if piece.len() >= BYTES_WRITTEN_TOGETHER {
                production.write(&piece)?;
                piece.clear();
            }
        }
        production.write(&piece)?;
        let kept = production.finished();
        self.look_for_blocks_announced_otherwise_in(Rc::clone(&kept))
            .map_err(ModuleError::Input)?;
        let mut where_read = WhereItLies::noted_in(beyond.accounts());
        where_read.read_on_from(self.window_of(lines));
        Ok(PartBytes::Decoded {
            kept,
            from: ReadFrom::TheObject(Box::new(where_read)),
            ended: DecodingEnd::WhereTheFormatEndsIt,
        })
    }

    fn made_again_as_it_is_read(
        &mut self,
        lines: EncodedLines,
        beyond: &ModuleContext,
    ) -> Result<PartBytes<'o>, ModuleError> {
        let refused = || ModuleError::Store(StoreError::Refused(Limit::ExtraSize));
        let window = self.window_of(lines);
        let last = if let Some(last) = &self.decoded_last {
            last
        } else {
            let last = beyond
                .reading_beyond_the_reference()
                .and_then(DecodedLast::within)
                .ok_or_else(refused)?;
            self.decoded_last.insert(last)
        };
        let decoded = DecodedText::of(&self.text, lines, last)?.ok_or_else(refused)?;
        self.look_for_blocks_announced_otherwise_in(Rc::new(decoded.clone()))
            .map_err(ModuleError::Input)?;
        Ok(PartBytes::Regenerable(Box::new(
            decoded.lying_in(beyond.accounts(), window),
        )))
    }

    const fn window_of(&self, lines: EncodedLines) -> ObjectWindow {
        let from = self.characters.place_of(lines.from);
        ObjectWindow {
            offset: from,
            length: self.characters.place_of(lines.to).saturating_sub(from),
        }
    }
}

fn kind_of_the_text(context: &ModuleContext) -> ObjectKind {
    context
        .blocks_handed_on()
        .map_or(context.current_kind(), BlocksHandedOn::kind_of_the_text)
}

fn each_reading_is_wanted(context: &ModuleContext) -> bool {
    context
        .blocks_handed_on()
        .is_some_and(BlocksHandedOn::each_reading_is_wanted)
}

enum Next<'o> {
    Part(Part<'o>),
    DataNotDecoded,
}

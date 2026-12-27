use std::collections::VecDeque;
use std::rc::Rc;

use debar_image::FoundBy;
use debar_platform::input::{InputError, ObjectBytes};

use crate::byte_store::StoreError;
use crate::context::ModuleContext;
use crate::encoded_lines::decoded_text::{DecodedLast, DecodedText};
use crate::encoded_lines::decoding::EncodedLines;
use crate::encoded_lines::encoded_blocks::{
    BlockEnded, BlockSearch, EncodedBlock, does_not_decode, starts_a_block,
};
use crate::encoded_lines::line_decoding::characters_past_a_uuencoded_line;
use crate::encoded_lines::lines::{
    LineReader, RawLine, Reading, charge_work_on, without_line_ends,
};
use crate::encoded_lines::uuencoded_block::announces_a_uuencoded_block;
use crate::encoded_text::{
    CHECKSUM_AND_PADDING_CHARACTERS, EncodedDataInAText, EncodedText,
    characters_before_a_quoted_line,
};
use crate::facts::{Fact, Unsupported};
use crate::limits::Limit;
use crate::lines_read::Decoded;
use crate::module::{ModuleError, ModuleOutput, ObjectWindow, Part, PartBytes, PartRole};
use crate::object::Object;
use crate::uuencoded_files::first_block::ReadAlready;
use crate::uuencoded_files::one_byte_a_character::OneByteACharacter;
use crate::uuencoded_files::prefixed_blocks::{EndedBehindAPrefix, PrefixedBlocks};

const UTF_8_MARK: &[u8] = b"\xef\xbb\xbf";
const START_OF_A_BLOCK: &[u8] = b"begin";
const END_OF_A_BLOCK: &[u8] = b"end";
const WORK_OF_LOOKING_FOR_BLOCKS_IN_A_LINE_IN_BYTES: usize = 48;
const WORK_OF_A_BLOCK_IN_BYTES: usize = 1024;

enum Found {
    Lines(EncodedLines),
    DataNotDecoded,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Announced {
    Nothing,
    NextLineIsItsFirst,
    StartsWithALineThatDoesNotDecode,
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

struct Noted {
    characters_were_passed_over: bool,
    data_was_shown: bool,
    an_announced_block_is_damaged: bool,
}

pub struct EveryBlock<'o> {
    text: Object<'o>,
    characters: Characters,
    recognised: EncodedDataInAText<'o>,
    lines: LineReader<'o>,
    read_already: ReadAlready,
    search: BlockSearch,
    prefixed: Option<PrefixedBlocks>,
    line_goes_on: bool,
    read_by_another_walk: Option<OneByteACharacter<'o>>,
    data_shown: bool,
    announced: Announced,
    data_shown_and_not_met: Option<u64>,
    decoded_last: Option<Rc<DecodedLast>>,
    found: VecDeque<Found>,
    noted: Noted,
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
        let wide = OneByteACharacter::of_a_text_typed(&text, context.current_kind())?;
        let characters = Characters {
            first_at: 0,
            bytes_each: 1,
        };
        Ok(Some(Self {
            read_by_another_walk: wide,
            ..Self::of(text.clone(), text, characters, read_already)
        }))
    }

    pub fn of_two_bytes_a_character(
        text: &Object<'o>,
        context: &ModuleContext,
    ) -> Result<Option<Self>, InputError> {
        let Some(beyond) = context.beyond_the_reference() else {
            return Ok(None);
        };
        let written = text.clone().read_again_and_metered_by(beyond.work());
        let wide = OneByteACharacter::of_a_text_typed(&written, context.current_kind())?;
        Ok(wide.map(|wide| {
            let characters = Characters {
                first_at: wide.starts_at(),
                bytes_each: 2,
            };
            let text = Object::kept(Rc::new(wide), beyond.work());
            Self::of(text, written, characters, ReadAlready::Nothing)
        }))
    }

    fn of(
        text: Object<'o>,
        written: Object<'o>,
        characters: Characters,
        read_already: ReadAlready,
    ) -> Self {
        let from = match read_already {
            ReadAlready::AWholeBlock { up_to } => up_to,
            ReadAlready::Nothing | ReadAlready::Lines { .. } => 0,
        };
        Self {
            lines: LineReader::new(&text, from, text.length(), Reading::Again),
            text,
            characters,
            recognised: EncodedDataInAText::new(written).in_a_shell_archive_too(),
            read_already,
            search: BlockSearch::default(),
            prefixed: None,
            line_goes_on: false,
            read_by_another_walk: None,
            data_shown: false,
            announced: Announced::Nothing,
            data_shown_and_not_met: None,
            decoded_last: None,
            found: VecDeque::new(),
            noted: Noted {
                characters_were_passed_over: false,
                data_was_shown: read_already != ReadAlready::Nothing,
                an_announced_block_is_damaged: false,
            },
            finished: false,
        }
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
        let Some(line) = self.lines.next_line()? else {
            self.finished = true;
            return self.end(beyond);
        };
        charge_work_on(
            &self.text,
            WORK_OF_LOOKING_FOR_BLOCKS_IN_A_LINE_IN_BYTES.saturating_add(line.text.len()),
        )?;
        if std::mem::replace(&mut self.line_goes_on, line.cut) {
            self.search.goes_on(&line);
            if let Some(prefixed) = &mut self.prefixed {
                prefixed.goes_on(&line);
            }
            return Ok(());
        }
        self.look_for_characters_no_decoder_takes(&line);
        self.search.next(&line, line.after(), false, false);
        for ended in self.search.take_ended() {
            self.block_ended(ended, 0, true, beyond)?;
        }
        if line.leaves_bytes_out() && self.data_shown && self.search.any_block_is_open() {
            self.name_damage(beyond);
        }
        if let Some(mut prefixed) = self.prefixed.take() {
            let ended = prefixed.next(&line);
            let went_on = ended.prefix_went_on;
            self.blocks_ended_behind_a_prefix(ended, &prefixed, beyond)?;
            self.prefixed = went_on.then_some(prefixed);
        }
        self.look_at_a_line_of_an_announced_block(&line);
        self.look_for_a_start(&line)
    }

    fn look_for_characters_no_decoder_takes(&mut self, line: &RawLine) {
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
        if are_passed_over && self.data_shown && !self.noted.characters_were_passed_over {
            self.noted.characters_were_passed_over = true;
            self.found.push_back(Found::DataNotDecoded);
        }
    }

    fn end(&mut self, beyond: &mut ModuleContext) -> Result<(), InputError> {
        let end = self.text.length();
        self.search.end(end);
        for ended in self.search.take_ended() {
            self.block_ended(ended, 0, true, beyond)?;
        }
        if let Some(mut prefixed) = self.prefixed.take() {
            let ended = prefixed.end(end);
            self.blocks_ended_behind_a_prefix(ended, &prefixed, beyond)?;
        }
        self.name_what_was_shown_and_not_met();
        if self.noted.data_was_shown && self.noted.an_announced_block_is_damaged {
            beyond.reached_silently(Limit::DamagedStructure);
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
        if !start.starts_with(START_OF_A_BLOCK) {
            if starts_a_block(text) {
                self.data_shown = false;
            }
            return Ok(());
        }
        let ahead = u64::try_from(marked.saturating_add(prefix)).unwrap_or(u64::MAX);
        let mark_at = self.characters.place_of(line.start.saturating_add(ahead));
        self.data_shown = self.recognised.starts_at(EncodedText::Uuencoded, mark_at)?;
        let shows_no_data = !self.data_shown
            && prefix == 0
            && announces_a_uuencoded_block(start)
            && !self.another_walk_reads_the_line_at(line.start)?;
        self.announced = if shows_no_data {
            Announced::NextLineIsItsFirst
        } else {
            Announced::Nothing
        };
        if !self.data_shown || self.another_walk_reads_the_line_at(line.start)? {
            self.data_shown = false;
            return Ok(());
        }
        self.noted.data_was_shown = true;
        self.name_what_was_shown_and_not_met();
        self.data_shown_and_not_met = Some(line.start);
        if prefix > 0 {
            self.prefixed = Some(PrefixedBlocks::starting_with(before, line));
        }
        Ok(())
    }

    fn name_what_was_shown_and_not_met(&mut self) {
        if self.data_shown_and_not_met.take().is_some() {
            self.found.push_back(Found::DataNotDecoded);
        }
    }

    fn name_damage(&mut self, beyond: &mut ModuleContext) {
        self.data_shown_and_not_met = None;
        beyond.reached_silently(Limit::DamagedStructure);
    }

    fn blocks_ended_behind_a_prefix(
        &mut self,
        behind: EndedBehindAPrefix,
        blocks: &PrefixedBlocks,
        beyond: &mut ModuleContext,
    ) -> Result<(), InputError> {
        for ended in behind.ended {
            self.block_ended(
                ended,
                blocks.characters_before_each_line(),
                behind.prefix_went_on,
                beyond,
            )?;
        }
        Ok(())
    }

    fn block_ended(
        &mut self,
        ended: BlockEnded,
        characters_before_each: usize,
        ended_by_a_line: bool,
        beyond: &mut ModuleContext,
    ) -> Result<(), InputError> {
        match ended {
            BlockEnded::BinhexFile { .. }
            | BlockEnded::EncryptedText
            | BlockEnded::QuotedTextNotDecoded => {}
            BlockEnded::Damaged { .. } => {
                if self.data_shown {
                    self.name_damage(beyond);
                }
            }
            BlockEnded::Block { block, .. }
                if self.another_walk_reads_the_line_at(block.announced_at)? => {}
            BlockEnded::Block { block, damaged } => {
                let is_cut_short = block.decoded == Decoded::Uuencoded
                    && (!ended_by_a_line || block.to >= self.text.length());
                if self.data_shown && (damaged || is_cut_short) {
                    self.name_damage(beyond);
                }
                if self.data_shown_and_not_met == Some(block.announced_at) {
                    self.data_shown_and_not_met = None;
                }
                self.lines_found(block, characters_before_each);
            }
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

    fn look_at_a_line_of_an_announced_block(&mut self, line: &RawLine) {
        let text = without_line_ends(&line.text);
        match self.announced {
            Announced::NextLineIsItsFirst => {
                self.announced = if line.leaves_bytes_out() || does_not_decode(text) {
                    Announced::StartsWithALineThatDoesNotDecode
                } else {
                    Announced::Nothing
                };
            }
            Announced::StartsWithALineThatDoesNotDecode if text == END_OF_A_BLOCK => {
                self.announced = Announced::Nothing;
                self.noted.an_announced_block_is_damaged = true;
            }
            Announced::StartsWithALineThatDoesNotDecode | Announced::Nothing => {}
        }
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
        let others: &[Decoded] = if block.goes_on_after_padding {
            &[
                Decoded::Base64StartedAgainAfterPadding,
                Decoded::Base64WithPaddingPassedOver,
            ]
        } else {
            &[]
        };
        self.found.extend(
            std::iter::once(&block.decoded)
                .chain(others)
                .map(|decoded| {
                    Found::Lines(EncodedLines {
                        from: block.from,
                        to: block.to,
                        decoded: *decoded,
                        characters_before_each,
                    })
                }),
        );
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
        let refused = || ModuleError::Store(StoreError::Refused(Limit::ExtraSize));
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
        if decoded.length() == 0 {
            return Ok(None);
        }
        let from = self.characters.place_of(lines.from);
        let window = ObjectWindow {
            offset: from,
            length: self.characters.place_of(lines.to).saturating_sub(from),
        };
        Ok(Some(Part {
            bytes: PartBytes::Regenerable(Box::new(decoded.lying_in(beyond.accounts(), window))),
            role: PartRole::Child {
                kind: None,
                found_by: FoundBy::DebarAlone,
            },
        }))
    }
}

enum Next<'o> {
    Part(Part<'o>),
    DataNotDecoded,
}

use std::collections::VecDeque;
use std::rc::Rc;

use debar_image::FoundBy;
use debar_platform::input::{InputError, ObjectBytes};

use crate::accounts::{DecodingEnd, ReadFrom, WhereItLies};
use crate::byte_store::StoreError;
use crate::context::ModuleContext;
use crate::encoded_lines::decoded_text::{DecodedLast, DecodedText};
use crate::encoded_lines::decoding::{Decoding, EncodedLines};
use crate::encoded_lines::encoded_blocks::{BlockEnded, BlockSearch, EncodedBlock, starts_a_block};
use crate::encoded_lines::lines::{LineReader, RawLine, Reading, charge_work_on};
use crate::encoded_text::characters_before_a_quoted_line;
use crate::limits::Limit;
use crate::lines_read::Decoded;
use crate::module::{ModuleError, ModuleOutput, ObjectWindow, Part, PartBytes, PartRole};
use crate::object::Object;
use crate::uuencoded_files::first_block::ReadAlready;
use crate::uuencoded_files::one_byte_a_character::OneByteACharacter;
use crate::uuencoded_files::prefixed_blocks::{EndedBehindAPrefix, PrefixedBlocks};

const UTF_8_MARK: &[u8] = b"\xef\xbb\xbf";
const WORK_OF_LOOKING_FOR_BLOCKS_IN_A_LINE_IN_BYTES: usize = 48;
const WORK_OF_A_BLOCK_IN_BYTES: usize = 1024;
const BYTES_WRITTEN_TOGETHER: usize = 8 * 1024;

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

pub struct EveryBlock<'o> {
    text: Object<'o>,
    characters: Characters,
    lines: LineReader<'o>,
    read_already: ReadAlready,
    search: BlockSearch,
    prefixed: Option<PrefixedBlocks>,
    a_line_goes_on: bool,
    read_by_another_walk: Option<OneByteACharacter<'o>>,
    is_made_again_as_it_is_read: bool,
    decoded_last: Option<Rc<DecodedLast>>,
    found: VecDeque<EncodedLines>,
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
        let is_regenerated = text.is_regenerated();
        Ok(Some(Self {
            read_by_another_walk: wide,
            ..Self::of(text, is_regenerated, characters, read_already)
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
            Self::of(
                text,
                written.is_regenerated(),
                characters,
                ReadAlready::Nothing,
            )
        }))
    }

    fn of(
        text: Object<'o>,
        is_made_again_as_it_is_read: bool,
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
            is_made_again_as_it_is_read,
            read_already,
            search: BlockSearch::default(),
            prefixed: None,
            a_line_goes_on: false,
            read_by_another_walk: None,
            decoded_last: None,
            found: VecDeque::new(),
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
        let limit = match self.next_found(&beyond) {
            Ok(None) => {
                owed.was_never_of_this_format("every line was read");
                context.name_what_was_left_out_of(beyond);
                return Ok(None);
            }
            Ok(Some(part)) => {
                context.name_what_was_left_out_of(beyond);
                return Ok(Some(owed.handed_on_as(part)));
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

    fn next_found(&mut self, beyond: &ModuleContext) -> Result<Option<Part<'o>>, ModuleError> {
        loop {
            if let Some(lines) = self.found.pop_front() {
                if let Some(part) = self.decoded(lines, beyond)? {
                    return Ok(Some(part));
                }
            } else if self.finished {
                return Ok(None);
            } else {
                self.look_at_the_next_line()?;
            }
        }
    }

    fn look_at_the_next_line(&mut self) -> Result<(), InputError> {
        let Some(line) = self.lines.next_line()? else {
            self.finished = true;
            return self.end();
        };
        charge_work_on(
            &self.text,
            WORK_OF_LOOKING_FOR_BLOCKS_IN_A_LINE_IN_BYTES.saturating_add(line.text.len()),
        )?;
        if std::mem::replace(&mut self.a_line_goes_on, line.cut) {
            self.search.goes_on(&line);
            if let Some(prefixed) = &mut self.prefixed {
                prefixed.goes_on(&line);
            }
            return Ok(());
        }
        self.search.next(&line, line.after(), false, false);
        for ended in self.search.take_ended() {
            self.block_ended(ended, 0)?;
        }
        if let Some(mut prefixed) = self.prefixed.take() {
            let ended = prefixed.next(&line);
            let went_on = ended.prefix_went_on;
            self.blocks_ended_behind_a_prefix(ended, &prefixed)?;
            self.prefixed = went_on.then_some(prefixed);
        }
        self.look_for_a_quoted_start(&line);
        Ok(())
    }

    fn end(&mut self) -> Result<(), InputError> {
        let end = self.text.length();
        self.search.end(end);
        for ended in self.search.take_ended() {
            self.block_ended(ended, 0)?;
        }
        if let Some(mut prefixed) = self.prefixed.take() {
            let ended = prefixed.end(end);
            self.blocks_ended_behind_a_prefix(ended, &prefixed)?;
        }
        Ok(())
    }

    fn look_for_a_quoted_start(&mut self, line: &RawLine) {
        let text = line.text.as_slice();
        let unmarked = text
            .strip_prefix(UTF_8_MARK)
            .filter(|_| line.start == 0)
            .unwrap_or(text);
        let prefix = characters_before_a_quoted_line(unmarked);
        let (before, start) = unmarked.split_at_checked(prefix).unwrap_or_default();
        if prefix > 0 && starts_a_block(start) {
            self.prefixed = Some(PrefixedBlocks::starting_with(before, line));
        }
    }

    fn blocks_ended_behind_a_prefix(
        &mut self,
        behind: EndedBehindAPrefix,
        blocks: &PrefixedBlocks,
    ) -> Result<(), InputError> {
        for ended in behind.ended {
            self.block_ended(ended, blocks.characters_before_each_line())?;
        }
        Ok(())
    }

    fn block_ended(
        &mut self,
        ended: BlockEnded,
        characters_before_each: usize,
    ) -> Result<(), InputError> {
        if let BlockEnded::Block { block, .. } = ended
            && !self.another_walk_reads_the_line_at(block.announced_at)?
        {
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

    fn lines_found(&mut self, block: EncodedBlock, characters_before_each: usize) {
        let was_read = self.read_already
            == ReadAlready::Lines {
                from: block.from,
                to: block.to,
            };
        if was_read && !block.has_another_reading {
            return;
        }
        self.found.push_back(EncodedLines {
            from: block.from,
            to: block.to,
            decoded: if block.goes_on_after_padding {
                Decoded::Base64StartedAgainAfterPadding
            } else {
                block.decoded
            },
            characters_before_each,
        });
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

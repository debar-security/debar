use debar_platform::input::InputError;

use crate::hangul3_documents::reading_ahead::ReadingAhead;
use crate::module::ObjectWindow;

const FONT_LISTS: u8 = 7;
const COUNT_BYTES: u64 = 2;
const BYTES_OF_A_CHARACTER: u64 = 2;
const FONT_BYTES: u64 = 40;
const STYLE_BYTES: u64 = 238;
const DEEPEST_PARAGRAPH: usize = 16;
const PARAGRAPH_BYTES: u64 = 43;
const PARAGRAPH_BYTES_WITH_ITS_SHAPE: u64 = 230;
const LINE_BYTES: u64 = 14;
const CHARACTER_SHAPE_BYTES: u64 = 31;
const END_OF_THE_PARAGRAPH: u16 = 13;
const BYTES_BEFORE_THE_DATA: u32 = 8;
const BOX_CELLS_AT: u64 = 88;
const BOX_BYTES: u64 = 92;
const CELL_BYTES: u64 = 27;
const PICTURE_BYTES: u32 = 348;
const UNITS_FOR_A_PARAGRAPH: u64 = 9;
const UNITS_FOR_A_SPECIAL_CHARACTER: u64 = 6;
const UNITS_FOR_A_CHARACTERS_SHAPE: u64 = 3;

pub enum Found {
    Data(ObjectWindow),
    TheEnd { at: u64 },
    NotAsTheFormatSays,
}

enum Next {
    Paragraph,
    Characters,
}

enum Special {
    EndOfTheParagraph,
    Passed {
        to: u64,
    },
    HoldsData {
        data: ObjectWindow,
    },
    HoldsLists {
        from: u64,
        lists: u32,
        data: ObjectWindow,
    },
}

pub struct Paragraphs {
    at: u64,
    next: Next,
    characters: Characters,
    enclosing: Vec<Enclosing>,
    are_as_stated: bool,
}

#[derive(Debug, Clone, Copy, Default)]
struct Characters {
    stated: u64,
    read: u64,
}

struct Enclosing {
    lists_left: u32,
    characters: Characters,
}

impl Paragraphs {
    pub fn after_the_fonts_and_styles(
        body: &mut ReadingAhead<'_>,
    ) -> Result<Option<Self>, InputError> {
        let mut at = 0u64;
        for entry_bytes in
            std::iter::repeat_n(FONT_BYTES, usize::from(FONT_LISTS)).chain([STYLE_BYTES])
        {
            let Some(entries) = body.u16_at(at)? else {
                return Ok(None);
            };
            at = at
                .saturating_add(COUNT_BYTES)
                .saturating_add(u64::from(entries).saturating_mul(entry_bytes));
            if at >= body.length() {
                return Ok(None);
            }
        }
        Ok(Some(Self {
            at,
            next: Next::Paragraph,
            characters: Characters::default(),
            enclosing: Vec::new(),
            are_as_stated: true,
        }))
    }

    pub const fn are_as_stated(&self) -> bool {
        self.are_as_stated
    }

    pub fn next_found(&mut self, body: &mut ReadingAhead<'_>) -> Result<Found, InputError> {
        loop {
            let found = match self.next {
                Next::Paragraph => self.start_of_a_paragraph(body)?,
                Next::Characters => self.characters(body)?,
            };
            if let Some(found) = found {
                return Ok(found);
            }
        }
    }

    fn start_of_a_paragraph(
        &mut self,
        body: &mut ReadingAhead<'_>,
    ) -> Result<Option<Found>, InputError> {
        body.work_on_a_step(UNITS_FOR_A_PARAGRAPH)?;
        if self.enclosing.len() >= DEEPEST_PARAGRAPH {
            return Ok(Some(Found::NotAsTheFormatSays));
        }
        let Some(
            [
                keeps_the_shape,
                characters_low,
                characters_high,
                lines_low,
                lines_high,
                shapes,
            ],
        ) = body.bytes_at(self.at)?
        else {
            return Ok(Some(Found::NotAsTheFormatSays));
        };
        let characters = u16::from_le_bytes([characters_low, characters_high]);
        let lines = u16::from_le_bytes([lines_low, lines_high]);
        if characters == 0 {
            self.at = self.at.saturating_add(PARAGRAPH_BYTES);
            return Ok(self.end_of_a_list());
        }
        self.at = self
            .at
            .saturating_add(if keeps_the_shape == 0 {
                PARAGRAPH_BYTES_WITH_ITS_SHAPE
            } else {
                PARAGRAPH_BYTES
            })
            .saturating_add(u64::from(lines).saturating_mul(LINE_BYTES));
        if self.at >= body.length() {
            return Ok(Some(Found::NotAsTheFormatSays));
        }
        if shapes != 0 && !self.past_the_shapes_of(characters, body)? {
            return Ok(Some(Found::NotAsTheFormatSays));
        }
        self.characters = Characters {
            stated: u64::from(characters),
            read: 0,
        };
        self.next = Next::Characters;
        Ok(None)
    }

    fn end_of_a_list(&mut self) -> Option<Found> {
        let Some(enclosing) = self.enclosing.last_mut() else {
            return Some(Found::TheEnd { at: self.at });
        };
        enclosing.lists_left = enclosing.lists_left.saturating_sub(1);
        if enclosing.lists_left == 0 {
            self.characters = enclosing.characters;
            self.enclosing.pop();
            self.next = Next::Characters;
        }
        None
    }

    fn past_the_shapes_of(
        &mut self,
        characters: u16,
        body: &mut ReadingAhead<'_>,
    ) -> Result<bool, InputError> {
        body.work_on_a_step(u64::from(characters).saturating_mul(UNITS_FOR_A_CHARACTERS_SHAPE))?;
        for _ in 0..characters {
            let shape_follows = match body.u8_at(self.at)? {
                Some(0) => true,
                Some(1) => false,
                Some(_) | None => return Ok(false),
            };
            self.at = self.at.saturating_add(1);
            if shape_follows {
                self.at = self.at.saturating_add(CHARACTER_SHAPE_BYTES);
            }
        }
        Ok(true)
    }

    fn characters(&mut self, body: &mut ReadingAhead<'_>) -> Result<Option<Found>, InputError> {
        if self.at >= body.length() {
            self.next = Next::Paragraph;
            return Ok(None);
        }
        let ordinary = body.past_ordinary_characters(self.at)?;
        let passed = ordinary.end_at.saturating_sub(self.at);
        self.characters.read = self
            .characters
            .read
            .saturating_add(passed / BYTES_OF_A_CHARACTER);
        self.at = ordinary.end_at;
        let Some(special) = ordinary.ended_by else {
            if self.at >= body.length() {
                self.next = Next::Paragraph;
                return Ok(None);
            }
            return Ok(Some(Found::NotAsTheFormatSays));
        };
        body.work_on_a_step(UNITS_FOR_A_SPECIAL_CHARACTER)?;
        self.note_whether_as_stated(special, body)?;
        let data = match self.special(special, body)? {
            None => return Ok(Some(Found::NotAsTheFormatSays)),
            Some(Special::EndOfTheParagraph) => {
                self.at = self.at.saturating_add(COUNT_BYTES);
                self.next = Next::Paragraph;
                return Ok(None);
            }
            Some(Special::Passed { to }) => {
                self.at = to;
                return Ok(None);
            }
            Some(Special::HoldsData { data }) => {
                self.at = data.end();
                data
            }
            Some(Special::HoldsLists { from, lists, data }) => {
                self.at = from;
                self.enclosing.push(Enclosing {
                    lists_left: lists,
                    characters: self.characters,
                });
                self.next = Next::Paragraph;
                data
            }
        };
        Ok((data.length > 0).then_some(Found::Data(data)))
    }

    fn note_whether_as_stated(
        &mut self,
        special: u16,
        body: &mut ReadingAhead<'_>,
    ) -> Result<(), InputError> {
        let characters = characters_a_special_one_counts_for(special);
        self.characters.read = self.characters.read.saturating_add(characters);
        self.are_as_stated &= if special == END_OF_THE_PARAGRAPH {
            self.characters.read == self.characters.stated
        } else {
            let closing = characters
                .saturating_sub(1)
                .saturating_mul(BYTES_OF_A_CHARACTER);
            body.u16_at(self.at.saturating_add(closing))? == Some(special)
        };
        Ok(())
    }

    fn special(
        &self,
        character: u16,
        body: &mut ReadingAhead<'_>,
    ) -> Result<Option<Special>, InputError> {
        let at = self.at;
        let passed = |bytes: u64| Special::Passed {
            to: at.saturating_add(bytes),
        };
        let one_list_after = |bytes: u64| Special::HoldsLists {
            from: at.saturating_add(bytes),
            lists: 1,
            data: ObjectWindow {
                offset: at,
                length: 0,
            },
        };
        Ok(Some(match character {
            0..=5 | 12 | 27 | 29 => {
                let Some(length) = body.u32_at(at.saturating_add(2))? else {
                    return Ok(None);
                };
                let Some(data) = data_behind(at, BYTES_BEFORE_THE_DATA, length)
                    .filter(|data| data.end() <= body.length())
                else {
                    return Ok(None);
                };
                Special::HoldsData { data }
            }
            6 => passed(42),
            7 => passed(84),
            8 => passed(96),
            9 | 18..=21 => passed(8),
            10 => {
                let Some(cells) = body.u16_at(at.saturating_add(BOX_CELLS_AT))? else {
                    return Ok(None);
                };
                let from = at
                    .saturating_add(BOX_BYTES)
                    .saturating_add(u64::from(cells).saturating_mul(CELL_BYTES));
                if from >= body.length() {
                    return Ok(None);
                }
                Special::HoldsLists {
                    from,
                    lists: u32::from(cells).saturating_add(1),
                    data: ObjectWindow {
                        offset: at,
                        length: 0,
                    },
                }
            }
            11 => {
                let info_at = at.saturating_add(u64::from(BYTES_BEFORE_THE_DATA));
                let Some(length) = body.u32_at(info_at)? else {
                    return Ok(None);
                };
                let Some(data) = data_behind(info_at, PICTURE_BYTES, length)
                    .filter(|data| data.end() < body.length())
                else {
                    return Ok(None);
                };
                Special::HoldsLists {
                    from: data.end(),
                    lists: 1,
                    data,
                }
            }
            END_OF_THE_PARAGRAPH => Special::EndOfTheParagraph,
            14 => passed(92),
            15 => one_list_after(16),
            16 => one_list_after(18),
            17 => one_list_after(22),
            22 => passed(24),
            23 => passed(10),
            24 | 25 => passed(6),
            26 => passed(246),
            28 => passed(64),
            30 | 31 => passed(4),
            _ => return Ok(None),
        }))
    }
}

const fn characters_a_special_one_counts_for(special: u16) -> u64 {
    match special {
        END_OF_THE_PARAGRAPH => 1,
        7 => 42,
        8 => 48,
        22 => 12,
        23 => 5,
        24 | 25 => 3,
        26 => 123,
        28 => 32,
        30 | 31 => 2,
        _ => 4,
    }
}

fn data_behind(at: u64, before_it: u32, length: u32) -> Option<ObjectWindow> {
    let advance = u64::from(before_it.wrapping_add(length));
    let before_it = u64::from(before_it);
    (advance > 0).then(|| ObjectWindow {
        offset: at.saturating_add(before_it.min(advance)),
        length: advance.saturating_sub(before_it),
    })
}

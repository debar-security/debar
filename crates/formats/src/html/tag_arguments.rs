use std::collections::VecDeque;

use crate::held_bytes::{BoundedMemory, GrowingRoom};

const LANGUAGE: &[u8] = b"language";
const ENCODED_SCRIPT_LANGUAGES: [(&[u8], &[u8]); 2] = [
    (b"jscript.encode", b"javascript"),
    (b"vbscript.encode", b"vbscript"),
];
const ARGUMENTS_READ_AGAIN: [&[u8]; 5] = [b"href", b"src", b"dynsrc", b"title", b"action"];
const ALLOCATION_BOOKKEEPING_BYTES: usize = 16;
const PIECE_BYTES_OF_A_SHORT_TEXT: usize = 64;
const PIECE_BYTES_OF_A_LONG_TEXT: usize = 64 * 1024;
const TEXT_FOR_A_BYTE_OF_THE_LIST_OF_PIECES: usize = 1024;
const PART_OF_THE_ROOM_LEFT_FOR_A_SCRIPT_TAG: u64 = 8;

#[derive(Clone)]
pub struct Argument {
    name: Vec<u8>,
    pub value: Vec<u8>,
    pub has_a_value: bool,
}

impl Argument {
    const fn bytes_held(&self) -> usize {
        size_of::<Self>()
            .saturating_mul(2)
            .saturating_add(self.name.capacity())
            .saturating_add(self.value.capacity())
            .saturating_add(ALLOCATION_BOOKKEEPING_BYTES.saturating_mul(2))
    }
}

#[derive(Clone)]
pub struct ScriptTagMemory {
    most: Option<u64>,
    charged_to: Option<BoundedMemory>,
}

impl ScriptTagMemory {
    pub const NONE: Self = Self {
        most: Some(0),
        charged_to: None,
    };

    pub fn within(memory: &BoundedMemory) -> Self {
        Self {
            most: memory.most(),
            charged_to: Some(memory.clone()),
        }
    }

    pub fn the_same_each_time_within(memory: &BoundedMemory) -> Self {
        Self {
            most: memory.most().map(|most| {
                most.saturating_sub(memory.held()) / PART_OF_THE_ROOM_LEFT_FOR_A_SCRIPT_TAG
            }),
            charged_to: Some(memory.clone()),
        }
    }

    pub fn charged_by_its_reader(self) -> Self {
        Self {
            charged_to: None,
            ..self
        }
    }
}

struct ScriptTagRoom {
    most: Option<u64>,
    held: usize,
    charged: Option<GrowingRoom>,
}

impl Clone for ScriptTagRoom {
    fn clone(&self) -> Self {
        Self {
            most: self.most,
            held: self.held,
            charged: None,
        }
    }
}

impl ScriptTagRoom {
    fn within(memory: &ScriptTagMemory) -> Self {
        Self {
            most: memory.most,
            held: 0,
            charged: memory.charged_to.as_ref().map(BoundedMemory::growing_room),
        }
    }

    fn holds(&mut self, bytes: usize) -> bool {
        let fits = self.most.is_none_or(|most| widened(bytes) <= most)
            && self.charged.as_mut().is_none_or(|charged| {
                charged.grown_by(widened(bytes).saturating_sub(charged.charged()))
            });
        if fits {
            self.held = bytes;
        }
        fits
    }

    fn give_back(&mut self) {
        self.held = 0;
        if let Some(charged) = &mut self.charged {
            charged.shrunk_to(0);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LanguageOfAScript {
    NotRead,
    Encoded,
    Plain,
}

#[derive(Clone)]
pub struct TagArguments {
    read_again: Vec<Argument>,
    read_again_bytes: usize,
    of_a_script: TextInPieces,
    of_a_script_are_whole: bool,
    language: LanguageOfAScript,
    a_script_tag_was_rewritten_in_part: bool,
    room: ScriptTagRoom,
}

impl TagArguments {
    pub fn within(memory: &ScriptTagMemory) -> Self {
        Self {
            read_again: Vec::new(),
            read_again_bytes: 0,
            of_a_script: TextInPieces::default(),
            of_a_script_are_whole: true,
            language: LanguageOfAScript::NotRead,
            a_script_tag_was_rewritten_in_part: false,
            room: ScriptTagRoom::within(memory),
        }
    }

    pub fn forget_every_argument(&mut self) {
        self.read_again.clear();
        self.read_again_bytes = 0;
        self.forget_those_of_a_script();
        self.of_a_script_are_whole = true;
        self.language = LanguageOfAScript::NotRead;
    }

    fn forget_those_of_a_script(&mut self) {
        self.of_a_script = TextInPieces::default();
        self.room.give_back();
    }

    pub fn keep(&mut self, tag: &[u8], name: &[u8], value: Option<&[u8]>) {
        if tag == b"script" {
            self.keep_one_of_a_script(name, value.unwrap_or_default());
        } else if ARGUMENTS_READ_AGAIN.contains(&name) && self.read_again(name).is_none() {
            let argument = Argument {
                name: name.to_vec(),
                value: value.unwrap_or_default().to_vec(),
                has_a_value: value.is_some(),
            };
            self.read_again_bytes = self.read_again_bytes.saturating_add(argument.bytes_held());
            self.read_again.push(argument);
        }
    }

    fn keep_one_of_a_script(&mut self, name: &[u8], value: &[u8]) {
        let mut written_value = value;
        if self.language == LanguageOfAScript::NotRead && name == LANGUAGE {
            self.language = match decoded_language(value) {
                Some(decoded) => {
                    written_value = decoded;
                    LanguageOfAScript::Encoded
                }
                None => LanguageOfAScript::Plain,
            };
        }
        if self.language == LanguageOfAScript::Plain {
            self.forget_those_of_a_script();
            return;
        }
        let written: &[&[u8]] = if written_value.is_empty() {
            &[b" ", name]
        } else {
            &[b" ", name, b"=\"", written_value, b"\""]
        };
        let length = written
            .iter()
            .fold(self.of_a_script.length, |length, part| {
                length.saturating_add(part.len())
            });
        self.of_a_script_are_whole =
            self.of_a_script_are_whole && self.room.holds(TextInPieces::bytes_held_at(length));
        if self.of_a_script_are_whole {
            for part in written {
                self.of_a_script.write_lowercased(part);
            }
        }
    }

    pub fn read_again(&self, name: &[u8]) -> Option<&Argument> {
        self.read_again
            .iter()
            .find(|argument| argument.name == name)
    }

    pub fn are_of_an_encoded_script(&mut self) -> bool {
        let encoded = self.language == LanguageOfAScript::Encoded;
        self.a_script_tag_was_rewritten_in_part |= encoded && !self.of_a_script_are_whole;
        encoded
    }

    pub fn next_piece_of_a_script_tag(&mut self) -> Option<Vec<u8>> {
        let piece = self.of_a_script.pieces.pop_front();
        if piece.is_none() {
            self.forget_those_of_a_script();
        }
        piece
    }

    pub const fn a_script_tag_was_rewritten_in_part(&self) -> bool {
        self.a_script_tag_was_rewritten_in_part
    }

    pub const fn bytes_held(&self) -> usize {
        self.read_again_bytes.saturating_add(self.room.held)
    }

    pub const fn bytes_a_place_holds(&self) -> usize {
        self.read_again_bytes
            .saturating_add(self.of_a_script.bytes_a_copy_holds())
    }
}

#[derive(Clone, Default)]
struct TextInPieces {
    pieces: VecDeque<Vec<u8>>,
    length: usize,
}

impl TextInPieces {
    fn write_lowercased(&mut self, mut text: &[u8]) {
        while !text.is_empty() {
            let full = |piece: &Vec<u8>| piece.len() == piece.capacity();
            if self.pieces.back().is_none_or(full) {
                self.pieces
                    .push_back(Vec::with_capacity(Self::next_piece_at(self.length)));
            }
            let Some(piece) = self.pieces.back_mut() else {
                return;
            };
            let free = piece.capacity().saturating_sub(piece.len());
            let (now, later) = text.split_at(free.min(text.len()));
            piece.extend(now.iter().map(u8::to_ascii_lowercase));
            self.length = self.length.saturating_add(now.len());
            text = later;
        }
    }

    fn next_piece_at(length: usize) -> usize {
        length.clamp(PIECE_BYTES_OF_A_SHORT_TEXT, PIECE_BYTES_OF_A_LONG_TEXT)
    }

    fn bytes_held_at(length: usize) -> usize {
        length
            .saturating_add(Self::next_piece_at(length))
            .saturating_add(length / TEXT_FOR_A_BYTE_OF_THE_LIST_OF_PIECES)
    }

    const fn bytes_a_copy_holds(&self) -> usize {
        self.length
            .saturating_add(self.length / TEXT_FOR_A_BYTE_OF_THE_LIST_OF_PIECES)
    }
}

fn decoded_language(language: &[u8]) -> Option<&'static [u8]> {
    ENCODED_SCRIPT_LANGUAGES
        .iter()
        .find(|(encoded, _)| language.eq_ignore_ascii_case(encoded))
        .map(|(_, decoded)| *decoded)
}

fn widened(bytes: usize) -> u64 {
    u64::try_from(bytes).unwrap_or(u64::MAX)
}

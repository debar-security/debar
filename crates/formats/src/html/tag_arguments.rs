use std::collections::VecDeque;

use crate::held_bytes::{BoundedMemory, GrowingRoom};

const LANGUAGE: &[u8] = b"language";
const ENCODED_SCRIPT_LANGUAGES: [(&[u8], &[u8]); 2] = [
    (b"jscript.encode", b"javascript"),
    (b"vbscript.encode", b"vbscript"),
];
const ARGUMENTS_READ_AGAIN: [&[u8]; 5] = [b"href", b"src", b"dynsrc", b"title", b"action"];
const ALLOCATION_BOOKKEEPING_BYTES: usize = 16;
const BYTES_TO_SPARE_FOR_AN_ARGUMENT: usize = 32;
const BYTES_TO_SPARE_IN_A_LONG_TEXT: usize = 64 * 1024;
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
        let growth = self
            .of_a_script
            .growth_for(written.iter().map(|part| part.len()).sum());
        self.of_a_script_are_whole =
            self.of_a_script_are_whole && self.room.holds(growth.bytes_held);
        if self.of_a_script_are_whole {
            self.of_a_script.write_lowercased(written, growth);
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
        let piece = self.of_a_script.pop_first_piece();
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

    pub fn bytes_a_place_holds(&self) -> usize {
        self.read_again_bytes
            .saturating_add(self.of_a_script.bytes_a_copy_holds())
    }
}

#[derive(Default)]
struct TextInPieces {
    pieces: VecDeque<Vec<u8>>,
    length: usize,
    arguments: usize,
    bytes_of_the_pieces: usize,
    places_the_list_held_as_it_grew: usize,
}

struct GrowthOfAText {
    next_piece: Option<NextPiece>,
    bytes_of_the_pieces: usize,
    places_the_list_held_as_it_grew: usize,
    bytes_held: usize,
}

struct NextPiece {
    bytes: usize,
    places_in_the_list: usize,
}

impl Clone for TextInPieces {
    fn clone(&self) -> Self {
        let pieces: VecDeque<_> = self.pieces.iter().cloned().collect();
        Self {
            length: self.length,
            arguments: self.arguments,
            bytes_of_the_pieces: self.length,
            places_the_list_held_as_it_grew: pieces.len(),
            pieces,
        }
    }
}

impl TextInPieces {
    fn growth_for(&self, length: usize) -> GrowthOfAText {
        let beyond = length.saturating_sub(self.free_in_the_last_piece());
        let next_piece = (beyond > 0).then(|| {
            let places = self.pieces.capacity();
            NextPiece {
                bytes: beyond.saturating_add(self.bytes_to_spare()),
                places_in_the_list: if self.pieces.len() < places {
                    places
                } else {
                    places.saturating_add((places / 2).max(1))
                },
            }
        });
        let bytes_of_the_pieces = next_piece
            .as_ref()
            .map_or(self.bytes_of_the_pieces, |next| {
                self.bytes_of_the_pieces.saturating_add(next.bytes)
            });
        let places_the_list_held_as_it_grew = next_piece
            .as_ref()
            .filter(|next| next.places_in_the_list > self.pieces.capacity())
            .map_or(self.places_the_list_held_as_it_grew, |next| {
                next.places_in_the_list
                    .saturating_add(self.pieces.capacity())
            });
        let pieces = self
            .pieces
            .len()
            .saturating_add(usize::from(next_piece.is_some()));
        GrowthOfAText {
            next_piece,
            bytes_of_the_pieces,
            places_the_list_held_as_it_grew,
            bytes_held: bytes_of_pieces_and_their_list(
                bytes_of_the_pieces,
                pieces,
                places_the_list_held_as_it_grew,
            ),
        }
    }

    fn bytes_to_spare(&self) -> usize {
        self.arguments
            .saturating_add(1)
            .saturating_mul(BYTES_TO_SPARE_FOR_AN_ARGUMENT)
            .min(self.length.max(BYTES_TO_SPARE_FOR_AN_ARGUMENT))
            .min(BYTES_TO_SPARE_IN_A_LONG_TEXT)
    }

    fn free_in_the_last_piece(&self) -> usize {
        self.pieces
            .back()
            .map_or(0, |piece| piece.capacity().saturating_sub(piece.len()))
    }

    fn write_lowercased(&mut self, written: &[&[u8]], growth: GrowthOfAText) {
        let mut free = self.free_in_the_last_piece();
        let mut next_piece = growth.next_piece.map(|next| {
            let list_grows_by = next.places_in_the_list.saturating_sub(self.pieces.len());
            self.pieces.reserve_exact(list_grows_by);
            Vec::with_capacity(next.bytes)
        });
        for text in written {
            let (now, later) = text.split_at(free.min(text.len()));
            if let Some(last) = self.pieces.back_mut() {
                last.extend(now.iter().map(u8::to_ascii_lowercase));
            }
            if let Some(next) = &mut next_piece {
                next.extend(later.iter().map(u8::to_ascii_lowercase));
            }
            free = free.saturating_sub(now.len());
            self.length = self.length.saturating_add(text.len());
        }
        self.pieces.extend(next_piece);
        self.arguments = self.arguments.saturating_add(1);
        self.bytes_of_the_pieces = growth.bytes_of_the_pieces;
        self.places_the_list_held_as_it_grew = growth.places_the_list_held_as_it_grew;
    }

    fn pop_first_piece(&mut self) -> Option<Vec<u8>> {
        let piece = self.pieces.pop_front()?;
        self.length = self.length.saturating_sub(piece.len());
        self.bytes_of_the_pieces = self.bytes_of_the_pieces.saturating_sub(piece.capacity());
        Some(piece)
    }

    fn bytes_a_copy_holds(&self) -> usize {
        bytes_of_pieces_and_their_list(self.length, self.pieces.len(), self.pieces.len())
    }
}

fn bytes_of_pieces_and_their_list(bytes: usize, pieces: usize, places_in_the_list: usize) -> usize {
    let allocations = if pieces == 0 {
        0
    } else {
        pieces.saturating_add(1)
    };
    bytes
        .saturating_add(places_in_the_list.saturating_mul(size_of::<Vec<u8>>()))
        .saturating_add(allocations.saturating_mul(ALLOCATION_BOOKKEEPING_BYTES))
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

#[cfg(test)]
mod tests {
    use super::*;

    const RECORD_COUNTED_FOR_AN_ARGUMENT_KEPT_APART: usize = 112;
    const COUNTED_FOR_EACH_TEXT_KEPT_APART: usize = 16;

    fn counted_when_kept_apart(name: &str, value: &str) -> usize {
        [name, value]
            .into_iter()
            .filter(|text| !text.is_empty())
            .fold(
                RECORD_COUNTED_FOR_AN_ARGUMENT_KEPT_APART,
                |counted, text| {
                    counted
                        .saturating_add(text.len())
                        .saturating_add(COUNTED_FOR_EACH_TEXT_KEPT_APART)
                },
            )
    }

    fn allocated(text: &TextInPieces) -> usize {
        let allocations = usize::from(text.pieces.capacity() > 0).saturating_add(text.pieces.len());
        text.pieces
            .iter()
            .map(Vec::capacity)
            .sum::<usize>()
            .saturating_add(text.pieces.capacity().saturating_mul(size_of::<Vec<u8>>()))
            .saturating_add(allocations.saturating_mul(ALLOCATION_BOOKKEEPING_BYTES))
    }

    #[test]
    fn what_is_counted_for_a_scripts_tag_is_what_it_holds_and_never_more_than_its_arguments_apart()
    {
        const LENGTHS: [usize; 9] = [0, 1, 2, 15, 60, 200, 1000, 1023, 1024];
        let names = LENGTHS.map(|length| "N".repeat(length));
        let values = LENGTHS.map(|length| "v".repeat(length));
        for one in 0..LENGTHS.len().pow(2) {
            for other in 0..LENGTHS.len().pow(2) {
                let mut arguments = TagArguments::within(&ScriptTagMemory::within(
                    &BoundedMemory::bounded_by(None),
                ));
                let mut apart = 0usize;
                for kept in [one, other, one, one, other].repeat(12) {
                    let name = &names[kept / LENGTHS.len()];
                    let value = &values[kept % LENGTHS.len()];
                    if name.is_empty() && value.is_empty() {
                        continue;
                    }
                    let list_before = arguments.of_a_script.pieces.capacity();
                    arguments.keep(b"script", name.as_bytes(), Some(value.as_bytes()));
                    apart = apart.saturating_add(counted_when_kept_apart(name, value));

                    let text = &arguments.of_a_script;
                    let counted = arguments.bytes_held();
                    let held = allocated(text);
                    let list_as_it_grew = if text.pieces.capacity() == list_before {
                        0
                    } else {
                        list_before.saturating_mul(size_of::<Vec<u8>>())
                    };
                    assert!(
                        counted >= held.saturating_add(list_as_it_grew),
                        "{one}, {other}: {counted} counted, {held} held"
                    );
                    assert!(
                        counted <= held.saturating_add(held / 2).max(held.saturating_add(64)),
                        "{one}, {other}: {counted} counted, {held} held"
                    );
                    assert!(
                        counted <= apart,
                        "{one}, {other}: {counted} counted, {apart} for the arguments apart"
                    );
                    assert_eq!(arguments.bytes_a_place_holds(), allocated(&text.clone()));
                }
            }
        }
    }
}

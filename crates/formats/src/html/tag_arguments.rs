use crate::held_bytes::{BoundedMemory, GrowingRoom};

pub const LANGUAGE: &[u8] = b"language";
pub const PAGE_DIRECTIVE: &[u8] = b"%@";
const ENCODED_SCRIPT_LANGUAGES: [(&[u8], &[u8]); 2] = [
    (b"jscript.encode", b"javascript"),
    (b"vbscript.encode", b"vbscript"),
];
const ARGUMENTS_READ_AGAIN: [&[u8]; 5] = [b"href", b"src", b"dynsrc", b"title", b"action"];
const ALLOCATION_BOOKKEEPING_BYTES: usize = 16;
const PART_OF_THE_ROOM_LEFT_FOR_A_SCRIPT_TAG: u64 = 8;

#[derive(Clone)]
pub struct Argument {
    pub name: Vec<u8>,
    pub value: Vec<u8>,
    pub has_a_value: bool,
}

impl Argument {
    fn bytes_held(&self) -> usize {
        [&self.name, &self.value]
            .into_iter()
            .filter(|bytes| !bytes.is_empty())
            .fold(size_of::<Self>().saturating_mul(2), |held, bytes| {
                held.saturating_add(bytes.len())
                    .saturating_add(ALLOCATION_BOOKKEEPING_BYTES)
            })
    }

    fn give_back_what_it_does_not_fill(&mut self) {
        self.name.shrink_to_fit();
        self.value.shrink_to_fit();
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
        let held_with_it = self.held.saturating_add(bytes);
        let fits = self.most.is_none_or(|most| widened(held_with_it) <= most)
            && self
                .charged
                .as_mut()
                .is_none_or(|charged| charged.grown_by(widened(bytes)));
        if fits {
            self.held = held_with_it;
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
    Encoded(&'static [u8]),
    Plain,
}

#[derive(Clone)]
pub struct TagArguments {
    read_again: Vec<Argument>,
    read_again_bytes: usize,
    of_a_script: Vec<Argument>,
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
            of_a_script: Vec::new(),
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
        self.of_a_script = Vec::new();
        self.room.give_back();
    }

    pub fn keep_for(&mut self, tag: &[u8], argument: Argument) {
        match tag {
            b"script" => self.keep_one_of_a_script(argument),
            PAGE_DIRECTIVE => self.read_the_language_in(&argument),
            _ => self.keep_one_read_again(argument),
        }
    }

    pub fn keep_for_any_tag(&mut self, argument: Argument) {
        self.keep_one_read_again(argument.clone());
        self.keep_one_of_a_script(argument);
    }

    fn keep_one_read_again(&mut self, argument: Argument) {
        if ARGUMENTS_READ_AGAIN.contains(&argument.name.as_slice())
            && self.read_again(&argument.name).is_none()
        {
            self.read_again_bytes = self.read_again_bytes.saturating_add(argument.bytes_held());
            self.read_again.push(argument);
        }
    }

    fn read_the_language_in(&mut self, argument: &Argument) {
        if self.language == LanguageOfAScript::NotRead && argument.name == LANGUAGE {
            self.language = decoded_language(&argument.value)
                .map_or(LanguageOfAScript::Plain, LanguageOfAScript::Encoded);
        }
    }

    fn keep_one_of_a_script(&mut self, mut argument: Argument) {
        self.read_the_language_in(&argument);
        if self.language == LanguageOfAScript::Plain {
            self.forget_those_of_a_script();
            return;
        }
        self.of_a_script_are_whole =
            self.of_a_script_are_whole && self.room.holds(argument.bytes_held());
        if self.of_a_script_are_whole {
            argument.give_back_what_it_does_not_fill();
            self.of_a_script.push(argument);
        }
    }

    pub fn read_again(&self, name: &[u8]) -> Option<&Argument> {
        self.read_again
            .iter()
            .find(|argument| argument.name == name)
    }

    pub fn of_a_script(&self) -> &[Argument] {
        &self.of_a_script
    }

    pub const fn are_of_an_encoded_script(&self) -> bool {
        matches!(self.language, LanguageOfAScript::Encoded(_))
    }

    pub fn language_an_encoded_script_is_in(&mut self) -> Option<&'static [u8]> {
        match self.language {
            LanguageOfAScript::Encoded(decoded) => {
                self.a_script_tag_was_rewritten_in_part |= !self.of_a_script_are_whole;
                Some(decoded)
            }
            LanguageOfAScript::NotRead | LanguageOfAScript::Plain => None,
        }
    }

    pub const fn a_script_tag_was_rewritten_in_part(&self) -> bool {
        self.a_script_tag_was_rewritten_in_part
    }

    pub const fn bytes_held(&self) -> usize {
        self.read_again_bytes.saturating_add(self.room.held)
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

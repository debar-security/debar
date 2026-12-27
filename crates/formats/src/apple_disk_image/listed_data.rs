use debar_platform::input::InputError;

use crate::apple_disk_image::fed_list::{
    EndOfTheReading, ReadByTheReference, read_by_the_reference,
};
use crate::apple_disk_image::list_characters::ListCharacters;
use crate::apple_disk_image::property_list::{PropertyList, Token};
use crate::held_bytes::BoundedMemory;
use crate::object::Object;

const DEEPEST_ELEMENT_THE_REFERENCE_READS: u64 = 50;
const STEPS_TO_A_BLOCK_TABLE: usize = 7;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Wanted {
    List,
    RootDictionary,
    ForkKey,
    ForkDictionary,
    TablesKey,
    TablesContainer,
    DataKey,
    Data,
}

struct StepsMet {
    depths: Vec<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LooksAtTheNextToken {
    No,
    ForTheKeyOfTheTables,
    ForTheKeyOfTheData,
    ForTheTextOfTheData,
}

impl StepsMet {
    fn wanted(&self) -> Wanted {
        match self.depths.len() {
            0 => Wanted::List,
            1 => Wanted::RootDictionary,
            2 => Wanted::ForkKey,
            3 => Wanted::ForkDictionary,
            4 => Wanted::TablesKey,
            5 => Wanted::TablesContainer,
            6 => Wanted::DataKey,
            _ => Wanted::Data,
        }
    }

    fn last(&self) -> u64 {
        self.depths.last().copied().unwrap_or(0)
    }

    fn met_at(&mut self, depth: u64) {
        if self.depths.len() < STEPS_TO_A_BLOCK_TABLE {
            self.depths.push(depth);
        }
    }

    fn ended(&mut self, depth: u64) {
        let ends_the_container = self.wanted() == Wanted::DataKey && depth == self.last();
        if self.depths.is_empty() || !(depth < self.last() || ends_the_container) {
            return;
        }
        self.depths.pop();
        if matches!(
            self.wanted(),
            Wanted::ForkDictionary | Wanted::TablesContainer
        ) {
            self.depths.pop();
        }
    }

    fn started(&mut self, is: impl Fn(&[u8]) -> bool, depth: u64) -> LooksAtTheNextToken {
        if self.wanted() == Wanted::Data && depth == self.last() {
            self.depths.pop();
            if is(b"data") {
                return LooksAtTheNextToken::ForTheTextOfTheData;
            }
            return LooksAtTheNextToken::No;
        }
        if self.wanted() == Wanted::DataKey && depth > self.last() && is(b"key") {
            return LooksAtTheNextToken::ForTheKeyOfTheData;
        }
        if self.wanted() == Wanted::TablesContainer && depth == self.last() {
            if is(b"array") || is(b"dict") {
                self.met_at(depth);
                return LooksAtTheNextToken::No;
            }
            self.depths.pop();
        }
        let is_below = depth == self.last().saturating_add(1);
        if self.wanted() == Wanted::TablesKey && is_below && is(b"key") {
            return LooksAtTheNextToken::ForTheKeyOfTheTables;
        }
        if self.wanted() == Wanted::ForkDictionary && depth == self.last() {
            if is(b"dict") {
                self.met_at(depth);
                return LooksAtTheNextToken::No;
            }
            self.depths.pop();
        }
        let is_below = depth == self.last().saturating_add(1);
        let is_met = match self.wanted() {
            Wanted::List => is(b"plist"),
            Wanted::RootDictionary => is_below && is(b"dict"),
            Wanted::ForkKey => is_below && is(b"key"),
            Wanted::ForkDictionary
            | Wanted::TablesKey
            | Wanted::TablesContainer
            | Wanted::DataKey
            | Wanted::Data => false,
        };
        if is_met {
            self.met_at(depth);
        }
        LooksAtTheNextToken::No
    }
}

#[derive(Clone)]
pub struct ListedData<'o> {
    pub text: ListCharacters<'o>,
    pub read_by_the_reference: bool,
    pub is_one_text: bool,
}

struct DataMet<'o> {
    text: ListCharacters<'o>,
    is_where_the_reference_looks: bool,
    text_was_read: bool,
    has_a_node_behind: bool,
}

pub struct DataInTheList<'o> {
    list: PropertyList<'o>,
    read: ReadByTheReference,
    starts: u64,
    steps: StepsMet,
    looks: (LooksAtTheNextToken, u64),
    the_reference_stopped: bool,
    met: Option<DataMet<'o>>,
}

impl<'o> DataInTheList<'o> {
    pub fn of(list: &Object<'o>, memory: &BoundedMemory) -> Result<Self, InputError> {
        Ok(Self {
            read: read_by_the_reference(list, memory)?,
            starts: 0,
            list: PropertyList::read_from(list.clone())?,
            steps: StepsMet {
                depths: Vec::with_capacity(STEPS_TO_A_BLOCK_TABLE),
            },
            looks: (LooksAtTheNextToken::No, 0),
            the_reference_stopped: false,
            met: None,
        })
    }

    pub const fn end_of_the_reading(&self) -> EndOfTheReading {
        self.read.ended
    }

    pub fn next(&mut self) -> Result<Option<ListedData<'o>>, InputError> {
        loop {
            let Some(token) = self.list.next()? else {
                return Ok(self.met.take().map(|met| ListedData {
                    text: met.text,
                    read_by_the_reference: false,
                    is_one_text: false,
                }));
            };
            let mut read = None;
            if let Some(mut met) = self.met.take() {
                let is_text = matches!(token, Token::Text { .. });
                if is_text && !met.text_was_read {
                    met.text_was_read = true;
                    self.met = Some(met);
                } else {
                    read = Some(ListedData {
                        text: met.text,
                        read_by_the_reference: met.is_where_the_reference_looks
                            && met.text_was_read
                            && met.has_a_node_behind,
                        is_one_text: matches!(token, Token::End { .. }),
                    });
                }
            }
            self.follow(&token);
            if read.is_some() {
                return Ok(read);
            }
        }
    }

    fn follow(&mut self, token: &Token) {
        let (looks, at) = std::mem::replace(&mut self.looks, (LooksAtTheNextToken::No, 0));
        let is_looked_at = !matches!(looks, LooksAtTheNextToken::No);
        if let Token::Text { value } = token {
            let is_the_key = match looks {
                LooksAtTheNextToken::ForTheKeyOfTheTables => value.is(b"blkx"),
                LooksAtTheNextToken::ForTheKeyOfTheData => value.is(b"Data"),
                LooksAtTheNextToken::No | LooksAtTheNextToken::ForTheTextOfTheData => false,
            };
            if is_the_key {
                self.steps.met_at(at);
            }
            return;
        }
        match token {
            Token::Start {
                name,
                depth,
                is_empty,
                name_is_whole,
            } => {
                self.starts = self.starts.saturating_add(1);
                self.the_reference_stopped |=
                    *depth > DEEPEST_ELEMENT_THE_REFERENCE_READS && !is_looked_at;
                let looks = if is_looked_at || self.the_reference_stopped {
                    LooksAtTheNextToken::No
                } else {
                    self.steps
                        .started(|wanted| *name_is_whole && name.is(wanted), *depth)
                };
                if !(looks == LooksAtTheNextToken::ForTheTextOfTheData && *is_empty) {
                    self.looks = (looks, *depth);
                }
                if name.is(b"data") && !is_empty {
                    self.met = Some(DataMet {
                        text: self.list.characters().clone(),
                        is_where_the_reference_looks: looks
                            == LooksAtTheNextToken::ForTheTextOfTheData,
                        text_was_read: false,
                        has_a_node_behind: self.starts <= self.read.starts_with_a_node_behind,
                    });
                }
            }
            Token::End { depth } if !is_looked_at && !self.the_reference_stopped => {
                self.steps.ended(*depth);
            }
            Token::End { .. } | Token::Other | Token::Text { .. } => {}
        }
    }
}

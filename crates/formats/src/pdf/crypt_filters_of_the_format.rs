use crate::pdf::ciphers::Method;
use crate::pdf::encryption_settings::{count, method_of};
use crate::pdf::searchable::Searchable;
use crate::pdf::syntax::{Word, each_entry_read_alike, entries_read_alike};

const MOST_CRYPT_FILTERS_HELD: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CryptFilterNamed {
    NotListed,
    By(Method),
    Unread,
}

#[derive(Debug, PartialEq, Eq)]
pub enum CryptFiltersOfTheFormat {
    ListedForEveryProgram(Vec<(Word, Option<Method>)>),
    NotListedForEveryProgram,
}

impl CryptFiltersOfTheFormat {
    pub const NONE: Self = Self::ListedForEveryProgram(Vec::new());

    pub fn listed_in<T: Searchable + ?Sized>(text: &T, encryption: u64) -> Self {
        listed_alike(text, encryption)
            .map_or(Self::NotListedForEveryProgram, Self::ListedForEveryProgram)
    }

    pub fn named(&self, name: Option<&Word>) -> CryptFilterNamed {
        let (Self::ListedForEveryProgram(listed), Some(name)) =
            (self, name.and_then(|name| name.text()))
        else {
            return CryptFilterNamed::Unread;
        };
        let mut so_named = listed.iter().filter(|(listed, _)| listed.is(name));
        match (so_named.next(), so_named.next()) {
            (None, _) => CryptFilterNamed::NotListed,
            (Some((_, Some(method))), None) => CryptFilterNamed::By(*method),
            (Some(_), _) => CryptFilterNamed::Unread,
        }
    }
}

fn listed_alike<T: Searchable + ?Sized>(
    text: &T,
    encryption: u64,
) -> Option<Vec<(Word, Option<Method>)>> {
    let mut held = Vec::new();
    let [version, listed] = entries_read_alike(text, encryption, [b"V", b"CF"])?;
    let Some(listed) = listed else {
        return Some(held);
    };
    let version = count(version?)?;
    each_entry_read_alike(text, listed.at, &mut |name, filter| {
        let has_room = held.len() < MOST_CRYPT_FILTERS_HELD;
        has_room.then(|| held.push((*name, method_of(text, filter, version))))
    })?;
    Some(held)
}

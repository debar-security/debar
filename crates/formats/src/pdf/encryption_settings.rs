use crate::pdf::ciphers::Method;
use crate::pdf::file_key::Revision;
use crate::pdf::searchable::Searchable;
use crate::pdf::security_handler::{LEAST_KEY_BITS, MOST_RC4_KEY_BITS};
use crate::pdf::string_values::{StringStart, is_a_string_read_alike, string_start_at};
use crate::pdf::syntax::{Entry, Given, Token, Word, entries_read_alike};
use crate::pdf::tokens::{read_long, truncated_to_int};

pub const WRAPPED_KEY_BYTES: usize = 32;
const BITS_PER_BYTE: u64 = 8;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncryptionSettings {
    pub revision: Revision,
    pub owner: Vec<u8>,
    pub user: Vec<u8>,
    pub permissions: i32,
    pub owner_key: Option<Vec<u8>>,
    pub user_key: Option<Vec<u8>>,
    pub methods: Methods,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Methods {
    pub streams: Method,
    pub strings: Method,
    pub embedded_files: Method,
}

impl Methods {
    pub const fn all(method: Method) -> Self {
        Self {
            streams: method,
            strings: method,
            embedded_files: method,
        }
    }
}

pub fn settings_every_program_reads<T: Searchable + ?Sized>(
    text: &T,
    dictionary: u64,
) -> Option<EncryptionSettings> {
    let [
        handler,
        version,
        revision,
        key_length,
        permissions,
        metadata_encrypted,
        owner,
        user,
        owner_key,
        user_key,
        crypt_filters,
        streams,
        strings,
        embedded_files,
    ] = entries_read_alike(
        text,
        dictionary,
        [
            b"Filter",
            b"V",
            b"R",
            b"Length",
            b"P",
            b"EncryptMetadata",
            b"O",
            b"U",
            b"OE",
            b"UE",
            b"CF",
            b"StmF",
            b"StrF",
            b"EFF",
        ],
    )?;
    if !name(handler?)?.is(b"Standard") {
        return None;
    }
    let version = count(version?)?;
    let revision = match (version, count(revision?)?) {
        (1 | 2, 2) => Revision::Two,
        (1 | 2, 3) => Revision::Three {
            key_bytes: key_bytes(key_length)?,
        },
        (4, 4) => Revision::Four {
            metadata_encrypted: metadata_encrypted.map_or(Some(true), truth)?,
        },
        (5, 5) => Revision::Five,
        (5, 6) => Revision::Six,
        _ => return None,
    };
    let crypt_filters = CryptFilters {
        text,
        listed: crypt_filters,
        version,
    };
    let methods = match revision {
        Revision::Two | Revision::Three { .. } => Methods::all(Method::Rc4),
        Revision::Four { .. } | Revision::Five | Revision::Six => {
            let of_streams = crypt_filters.method(streams)?;
            let of_embedded_files = match embedded_files {
                Some(filter) => crypt_filters.method(Some(filter))?,
                None => of_streams,
            };
            if of_embedded_files != of_streams {
                return None;
            }
            Methods {
                streams: of_streams,
                strings: crypt_filters.method(strings)?,
                embedded_files: of_embedded_files,
            }
        }
    };
    let hashes = |entry| {
        let wanted = revision.hashes_bytes();
        string(text, entry, wanted)?.before_only_zeros(wanted)
    };
    let wrapped_key = |entry: Option<Entry>| match (revision, entry) {
        (Revision::Five | Revision::Six, Some(entry)) => string(text, entry, WRAPPED_KEY_BYTES)?
            .whole(WRAPPED_KEY_BYTES)
            .map(Some),
        _ => Some(None),
    };
    Some(EncryptionSettings {
        revision,
        owner: hashes(owner?)?,
        user: hashes(user?)?,
        permissions: whole_number(text, permissions?)?,
        owner_key: wrapped_key(owner_key)?,
        user_key: wrapped_key(user_key)?,
        methods,
    })
}

struct CryptFilters<'t, T: Searchable + ?Sized> {
    text: &'t T,
    listed: Option<Entry>,
    version: u64,
}

impl<T: Searchable + ?Sized> CryptFilters<'_, T> {
    fn method(&self, filter: Option<Entry>) -> Option<Method> {
        let Some(filter) = filter else {
            return Some(Method::Identity);
        };
        let filter = name(filter)?;
        let is_the_identity = filter.is(b"Identity");
        let Some(listed) = self.listed else {
            return is_the_identity.then_some(Method::Identity);
        };
        let [named] = entries_read_alike(self.text, listed.at, [filter.text()?])?;
        if is_the_identity {
            return named.is_none().then_some(Method::Identity);
        }
        method_of(self.text, named?, self.version)
    }
}

pub fn method_of<T: Searchable + ?Sized>(text: &T, filter: Entry, version: u64) -> Option<Method> {
    let [method] = entries_read_alike(text, filter.at, [b"CFM"])?;
    let method = name(method?)?;
    match version {
        4 if method.is(b"V2") => Some(Method::Rc4),
        4 if method.is(b"AESV2") => Some(Method::AesWithAnObjectKey),
        5 if method.is(b"AESV3") => Some(Method::AesWithTheFileKey),
        _ => None,
    }
}

fn key_bytes(length: Option<Entry>) -> Option<usize> {
    let bits = length.map_or(Some(u64::from(LEAST_KEY_BITS)), count)?;
    let is_a_length = (u64::from(LEAST_KEY_BITS)..=u64::from(MOST_RC4_KEY_BITS)).contains(&bits);
    let bytes = bits
        .checked_div(BITS_PER_BYTE)
        .filter(|bytes| is_a_length && bytes.checked_mul(BITS_PER_BYTE) == Some(bits))?;
    usize::try_from(bytes).ok()
}

const fn name(entry: Entry) -> Option<Word> {
    match entry.given {
        Given::InPlace(Token::Name(name)) => Some(name),
        _ => None,
    }
}

pub const fn count(entry: Entry) -> Option<u64> {
    match entry.given {
        Given::InPlace(Token::Count(count)) => Some(count),
        _ => None,
    }
}

fn truth(entry: Entry) -> Option<bool> {
    match entry.given {
        Given::InPlace(Token::Keyword(word)) if word.is(b"true") => Some(true),
        Given::InPlace(Token::Keyword(word)) if word.is(b"false") => Some(false),
        _ => None,
    }
}

fn whole_number<T: Searchable + ?Sized>(text: &T, entry: Entry) -> Option<i32> {
    let is_a_number = match entry.given {
        Given::InPlace(Token::Count(_)) => true,
        Given::InPlace(Token::Keyword(word)) => word.starts_with(b'-'),
        _ => false,
    };
    is_a_number
        .then(|| read_long(text, entry.at, entry.end.saturating_sub(entry.at)))
        .flatten()
        .map(truncated_to_int)
}

fn string<T: Searchable + ?Sized>(text: &T, entry: Entry, kept: usize) -> Option<StringStart> {
    (entry.given == Given::InPlace(Token::Text)
        && is_a_string_read_alike(text, entry.at, entry.end))
    .then(|| string_start_at(text, entry.at, entry.end, kept))
    .flatten()
}

#[cfg(test)]
mod tests {
    use super::settings_every_program_reads;

    const HASHES: &str =
        "/O (oooooooooooooooooooooooooooooooo) /U (uuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuu)";
    const HASHES_AND_KEYS: &str = "/O (oooooooooooooooooooooooooooooooooooooooooooooooo) /OE (pppppppppppppppppppppppppppppppp) /U (uuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuu) /UE (vvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvv)";

    #[derive(Debug, Clone, Copy)]
    enum Accepted {
        WithoutFilters,
        WithAFilter,
        WithTheIdentityAlone,
        WithWrappedKeys,
    }

    fn dictionary(accepted: Accepted) -> String {
        let (settings, hashes) = match accepted {
            Accepted::WithoutFilters => ("/V 2 /R 3 /Length 128", HASHES),
            Accepted::WithAFilter => (
                "/V 4 /R 4 /EncryptMetadata true /CF << /StdCF << /CFM /AESV2 >> >> /StmF /StdCF /StrF /StdCF /EFF /StdCF",
                HASHES,
            ),
            Accepted::WithTheIdentityAlone => ("/V 4 /R 4 /StmF /Identity", HASHES),
            Accepted::WithWrappedKeys => (
                "/V 5 /R 6 /CF << /StdCF << /CFM /AESV3 >> >> /StmF /StdCF /StrF /StdCF",
                HASHES_AND_KEYS,
            ),
        };
        format!("<< /Filter /Standard {settings} /P -4 {hashes} >>")
    }

    #[test]
    fn settings_one_thing_makes_uncertain_are_none() {
        for (accepted, from, to) in [
            (Accepted::WithoutFilters, "/P -4", "/P 4.5"),
            (Accepted::WithoutFilters, "/Length 128", "/Length 256"),
            (Accepted::WithoutFilters, "/Length 128", "/Length 100"),
            (Accepted::WithoutFilters, "(oo", "(\ro"),
            (Accepted::WithoutFilters, "(uu", "(\ru"),
            (
                Accepted::WithAFilter,
                "/EncryptMetadata true",
                "/EncryptMetadata 1",
            ),
            (
                Accepted::WithAFilter,
                "/EncryptMetadata true",
                "/EncryptMetadata /false",
            ),
            (Accepted::WithAFilter, "/EFF /StdCF", "/EFF 5 0 R"),
            (Accepted::WithAFilter, "/CFM /AESV2", "/CFM /AESV3"),
            (
                Accepted::WithTheIdentityAlone,
                "/StmF /Identity",
                "/StmF /StdCF",
            ),
            (Accepted::WithTheIdentityAlone, "/V 4", "/V 5"),
            (Accepted::WithWrappedKeys, "(oo", "(\ro"),
            (Accepted::WithWrappedKeys, "(pp", "(\rp"),
            (Accepted::WithWrappedKeys, "(uu", "(\ru"),
            (Accepted::WithWrappedKeys, "(vv", "(\rv"),
            (Accepted::WithWrappedKeys, "vv)", "vv\\000)"),
        ] {
            let certain = dictionary(accepted);
            let changed = certain.replacen(from, to, 1);
            assert_ne!(changed, certain, "{accepted:?}: {from:?}");
            assert!(
                settings_every_program_reads(certain.as_bytes(), 0).is_some(),
                "{accepted:?}"
            );
            assert_eq!(
                settings_every_program_reads(changed.as_bytes(), 0),
                None,
                "{accepted:?}: {to:?}"
            );
        }
    }
}

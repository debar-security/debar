use debar_matching::WorkMeter;
use debar_platform::input::InputError;

use crate::pdf::ciphers::{Decryption, Method};
use crate::pdf::file_key::{KeyMaterial, Revision, file_key_of_the_empty_password};
use crate::pdf::object_dictionary::HintTable;
use crate::pdf::objects::{ObjectTable, PdfObject, object_id};
use crate::pdf::searchable::Searchable;
use crate::pdf::string_values::{StringStart, string_start};
use crate::pdf::tokens::{dictionary_int, dictionary_value, is_c_space, is_digit, read_count};
use crate::pdf::two_way_search::Stretch;

const END_WINDOW: u64 = 2048;
const WINDOW_BEFORE_A_HINT_TABLE: u64 = 1024;
const END_OF_FILE_MARK: &[u8] = b"%%EOF";
const START_OF_THE_CROSS_REFERENCE: &[u8] = b"startxref";
const ENCRYPT_KEY: &[u8] = b"/Encrypt";
const ENCRYPT_METADATA_KEY: &[u8] = b"/EncryptMetadata";
const DOCUMENT_ID_KEY: &[u8] = b"/ID";
const STANDARD_HANDLER: &[u8] = b"/Standard";
const REVISION_KEY: &[u8] = b"/R";
const PERMISSIONS_KEY: &[u8] = b"/P";
const KEY_LENGTH_KEY: &[u8] = b"/Length";
const OWNER_KEY: &[u8] = b"/O";
const USER_KEY: &[u8] = b"/U";
const OWNER_KEY_WRAPPED_KEY: &[u8] = b"/OE";
const USER_KEY_WRAPPED_KEY: &[u8] = b"/UE";
const CRYPT_FILTERS_KEY: &[u8] = b"/CF";
const CRYPT_FILTER_METHOD_KEY: &[u8] = b"/CFM";
const STREAM_FILTER_KEY: &[u8] = b"/StmF";
const STRING_FILTER_KEY: &[u8] = b"/StrF";
const EMBEDDED_FILE_FILTER_KEY: &[u8] = b"/EFF";
const IDENTITY_FILTER: &[u8] = b"Identity";
const FALSE: &[u8] = b"false";
const UNREADABLE: i32 = -1;
const LEAST_KEY_BITS: i32 = 40;
const MOST_RC4_KEY_BITS: i32 = 128;
const BITS_PER_BYTE: i32 = 8;
const HASHES_BYTES_BEFORE_REVISION_5: usize = 32;
const HASHES_BYTES_FROM_REVISION_5: usize = 48;
const WRAPPED_KEY_BYTES: usize = 32;

#[derive(Default)]
pub struct StatedEncryption {
    handler_id: Option<u32>,
    document_id: Option<Vec<u8>>,
}

impl StatedEncryption {
    pub fn at_the_end_of<T: Searchable + ?Sized>(document: &T) -> Self {
        let mut stated = Self::default();
        let trailer_window = Window::before(document.length(), END_WINDOW);
        if the_trailer_is_read(document, trailer_window) {
            stated.replace_by_what_is_stated_in(document, trailer_window);
        }
        stated
    }

    pub fn replace_by_the_trailer_before<T: Searchable + ?Sized>(
        &mut self,
        hint_table: HintTable,
        document: &T,
    ) {
        let trailer_window = Window::before(hint_table.at, WINDOW_BEFORE_A_HINT_TABLE);
        self.replace_by_what_is_stated_in(document, trailer_window);
    }

    fn replace_by_what_is_stated_in<T: Searchable + ?Sized>(
        &mut self,
        document: &T,
        trailer_window: Window,
    ) {
        let Window { start, end } = trailer_window;
        if document.find(ENCRYPT_KEY, start, end).is_none() {
            return;
        }
        if let Some(handler_id) = encrypt_reference(document, start, end) {
            self.handler_id = Some(handler_id);
        }
        let length = end.saturating_sub(start);
        let kept = usize::try_from(length).unwrap_or(0);
        if let Some(document_id) = string_start(document, start, length, DOCUMENT_ID_KEY, kept) {
            self.document_id = Some(document_id.bytes);
        }
    }

    pub fn decryption<T: Searchable + ?Sized>(
        &self,
        document: &T,
        table: &ObjectTable,
        work: &WorkMeter,
    ) -> Result<Option<OpenedEncryption>, InputError> {
        let (Some(handler_id), Some(document_id)) = (self.handler_id, &self.document_id) else {
            return Ok(None);
        };
        let Some(chosen) = table.find_from(0, handler_id) else {
            return Ok(None);
        };
        let Some(handler) = table.get(chosen) else {
            return Ok(None);
        };
        let Some(decryption) = Dictionary::of(handler).decryption(document, document_id, work)?
        else {
            return Ok(None);
        };
        Ok(Some(OpenedEncryption {
            decryption,
            handler_start: handler.start,
            is_confirmed: false,
        }))
    }
}

pub struct OpenedEncryption {
    pub decryption: Decryption,
    pub handler_start: u64,
    pub is_confirmed: bool,
}

#[derive(Clone, Copy)]
struct Window {
    start: u64,
    end: u64,
}

impl Window {
    const fn before(end: u64, longest: u64) -> Self {
        Self {
            start: end.saturating_sub(longest),
            end,
        }
    }
}

fn the_trailer_is_read<T: Searchable + ?Sized>(document: &T, trailer_window: Window) -> bool {
    let after_the_first_byte = trailer_window.start.saturating_add(1);
    last_found(
        document,
        END_OF_FILE_MARK,
        after_the_first_byte,
        trailer_window.end,
    )
    .and_then(|end_of_file| {
        last_found(
            document,
            START_OF_THE_CROSS_REFERENCE,
            after_the_first_byte,
            end_of_file,
        )
    })
    .is_some()
}

fn last_found<T: Searchable + ?Sized>(
    document: &T,
    needle: &[u8],
    from: u64,
    end: u64,
) -> Option<u64> {
    let mut last = None;
    let mut at = from;
    while let Some(found) = document.find(needle, at, end) {
        last = Some(found);
        at = found.saturating_add(1);
    }
    last
}

fn encrypt_reference<T: Searchable + ?Sized>(document: &T, from: u64, end: u64) -> Option<u32> {
    let mut at = from;
    let found = loop {
        let found = document.find(ENCRYPT_KEY, at, end)?;
        if !holds_at(document, found, ENCRYPT_METADATA_KEY) {
            break found;
        }
        at = found.saturating_add(1);
    };
    let mut position = found.saturating_add(Searchable::length(ENCRYPT_KEY));
    let number = number_after_spaces(document, &mut position, end)?;
    let generation = number_after_spaces(document, &mut position, end)?;
    position = spaces_skipped(document, position, end);
    (document.byte(position)? == b'R').then(|| object_id(number, generation))
}

fn number_after_spaces<T: Searchable + ?Sized>(
    document: &T,
    position: &mut u64,
    end: u64,
) -> Option<u64> {
    *position = spaces_skipped(document, *position, end);
    if !is_digit(document.byte(*position)?) {
        return None;
    }
    let number = read_count(document, *position, end.saturating_sub(*position))?;
    while *position < end && document.byte(*position).is_some_and(is_digit) {
        *position = position.saturating_add(1);
    }
    Some(number)
}

fn spaces_skipped<T: Searchable + ?Sized>(document: &T, from: u64, end: u64) -> u64 {
    let mut at = from;
    while at < end && document.byte(at).is_some_and(is_c_space) {
        at = at.saturating_add(1);
    }
    at
}

fn holds_at<T: Searchable + ?Sized>(document: &T, at: u64, wanted: &[u8]) -> bool {
    document.find(wanted, at, at.saturating_add(Searchable::length(wanted))) == Some(at)
}

struct Dictionary {
    start: u64,
    end: u64,
}

struct HandlerFields {
    revision: Revision,
    owner: Vec<u8>,
    user: Vec<u8>,
    permissions: i32,
    owner_key: Option<Vec<u8>>,
    user_key: Option<Vec<u8>>,
}

impl Dictionary {
    const fn of(handler: &PdfObject) -> Self {
        Self {
            start: handler.start,
            end: handler.start.saturating_add(handler.size),
        }
    }

    fn length(&self) -> u64 {
        self.end.saturating_sub(self.start)
    }

    fn signed_length(&self) -> i64 {
        i64::try_from(self.length()).unwrap_or(i64::MAX)
    }

    fn decryption<T: Searchable + ?Sized>(
        &self,
        document: &T,
        document_id: &[u8],
        work: &WorkMeter,
    ) -> Result<Option<Decryption>, InputError> {
        Ok(self
            .handler_read(document, document_id, work)?
            .map(|(file_key, revision)| self.decryption_with(document, file_key, revision)))
    }

    fn handler_read<T: Searchable + ?Sized>(
        &self,
        document: &T,
        document_id: &[u8],
        work: &WorkMeter,
    ) -> Result<Option<(Vec<u8>, Revision)>, InputError> {
        let Some(material) = self.key_material(document) else {
            return Ok(None);
        };
        let file_key = file_key_of_the_empty_password(
            &KeyMaterial {
                revision: material.revision,
                owner: &material.owner,
                user: &material.user,
                permissions: material.permissions,
                document_id,
                owner_key: material.owner_key.as_deref(),
                user_key: material.user_key.as_deref(),
            },
            work,
        )?;
        Ok(file_key.map(|file_key| (file_key, material.revision)))
    }

    fn key_material<T: Searchable + ?Sized>(&self, document: &T) -> Option<HandlerFields> {
        let standard = document.find(STANDARD_HANDLER, self.start, self.end)?;
        let revision_number =
            dictionary_int(document, self.start, self.signed_length(), REVISION_KEY);
        let permissions =
            dictionary_int(document, self.start, self.signed_length(), PERMISSIONS_KEY);
        if revision_number < 6 && permissions == UNREADABLE {
            return None;
        }
        let key_bits = self.key_bits(document, standard)?;
        let metadata_encrypted = self.metadata_encrypted(document);
        let revision = match revision_number {
            2 => Revision::Two,
            3 => Revision::Three {
                key_bytes: usize::try_from(key_bits.min(MOST_RC4_KEY_BITS) / BITS_PER_BYTE).ok()?,
            },
            4 => Revision::Four { metadata_encrypted },
            5 => Revision::Five,
            6 => Revision::Six,
            _ => return None,
        };
        let hashes_bytes = match revision {
            Revision::Two | Revision::Three { .. } | Revision::Four { .. } => {
                HASHES_BYTES_BEFORE_REVISION_5
            }
            Revision::Five | Revision::Six => HASHES_BYTES_FROM_REVISION_5,
        };
        let owner = self.hashes(document, OWNER_KEY, hashes_bytes)?;
        let user = self.hashes(document, USER_KEY, hashes_bytes)?;
        let wrapped_keys_read = matches!(revision, Revision::Five | Revision::Six);
        let owner_key = wrapped_keys_read
            .then(|| self.wrapped_key(document, OWNER_KEY_WRAPPED_KEY))
            .flatten();
        let user_key = wrapped_keys_read
            .then(|| self.wrapped_key(document, USER_KEY_WRAPPED_KEY))
            .flatten();
        Some(HandlerFields {
            revision,
            owner,
            user,
            permissions,
            owner_key,
            user_key,
        })
    }

    fn decryption_with<T: Searchable + ?Sized>(
        &self,
        document: &T,
        file_key: Vec<u8>,
        revision: Revision,
    ) -> Decryption {
        let (streams, strings, embedded_files) = match revision {
            Revision::Two | Revision::Three { .. } => (Method::Rc4, Method::Rc4, Method::Rc4),
            Revision::Four { .. } | Revision::Five | Revision::Six => {
                let streams = self.crypt_filter_method(document, STREAM_FILTER_KEY);
                let strings = self.crypt_filter_method(document, STRING_FILTER_KEY);
                let embedded_files = if self.name(document, EMBEDDED_FILE_FILTER_KEY).is_some() {
                    self.crypt_filter_method(document, EMBEDDED_FILE_FILTER_KEY)
                } else {
                    streams
                };
                (streams, strings, embedded_files)
            }
        };
        Decryption {
            file_key,
            streams,
            strings,
            embedded_files,
        }
    }

    fn key_bits<T: Searchable + ?Sized>(&self, document: &T, standard: u64) -> Option<i32> {
        let after_the_handler = i64::try_from(self.end.saturating_sub(standard)).ok()?;
        let mut bits = dictionary_int(document, standard, after_the_handler, KEY_LENGTH_KEY);
        if bits == UNREADABLE {
            bits = dictionary_int(document, self.start, self.signed_length(), KEY_LENGTH_KEY);
        }
        let bits = bits.max(LEAST_KEY_BITS);
        (bits % BITS_PER_BYTE == 0).then_some(bits)
    }

    fn metadata_encrypted<T: Searchable + ?Sized>(&self, document: &T) -> bool {
        let Some(value) = dictionary_value(
            document,
            self.start,
            self.signed_length(),
            ENCRYPT_METADATA_KEY,
        ) else {
            return true;
        };
        !holds_at(document, value.at, FALSE)
    }

    fn string<T: Searchable + ?Sized>(
        &self,
        document: &T,
        key: &[u8],
        kept: usize,
    ) -> Option<StringStart> {
        string_start(document, self.start, self.length(), key, kept)
    }

    fn hashes<T: Searchable + ?Sized>(
        &self,
        document: &T,
        key: &[u8],
        wanted: usize,
    ) -> Option<Vec<u8>> {
        self.string(document, key, wanted)
            .filter(|value| value.bytes.len() == wanted && value.only_zeros_follow)
            .map(|value| value.bytes)
    }

    fn wrapped_key<T: Searchable + ?Sized>(&self, document: &T, key: &[u8]) -> Option<Vec<u8>> {
        let whole = u64::try_from(WRAPPED_KEY_BYTES).ok()?;
        self.string(document, key, WRAPPED_KEY_BYTES)
            .filter(|value| value.length == whole)
            .map(|value| value.bytes)
    }

    fn name<T: Searchable + ?Sized>(&self, document: &T, key: &[u8]) -> Option<Stretch> {
        name_value(document, self.start, self.end, key)
    }

    fn crypt_filter_method<T: Searchable + ?Sized>(&self, document: &T, key: &[u8]) -> Method {
        let Some(name) = self.name(document, key) else {
            return Method::Identity;
        };
        if name.length == Searchable::length(IDENTITY_FILTER)
            && holds_at(document, name.at, IDENTITY_FILTER)
        {
            return Method::Identity;
        }
        let Some(filters) = dictionary_value(
            document,
            self.start,
            self.signed_length(),
            CRYPT_FILTERS_KEY,
        ) else {
            return Method::Identity;
        };
        let Some(named) = name.found_again(document, filters.at, self.end) else {
            return Method::Identity;
        };
        let Some(method) = name_value(document, named, self.end, CRYPT_FILTER_METHOD_KEY) else {
            return Method::Refused;
        };
        if starts_with(document, method, b"V2") {
            Method::Rc4
        } else if starts_with(document, method, b"AESV2") {
            Method::AesWithAnObjectKey
        } else if starts_with(document, method, b"AESV3") {
            Method::AesWithTheFileKey
        } else {
            Method::Refused
        }
    }
}

fn starts_with<T: Searchable + ?Sized>(document: &T, name: Stretch, wanted: &[u8]) -> bool {
    name.length >= Searchable::length(wanted) && holds_at(document, name.at, wanted)
}

fn name_value<T: Searchable + ?Sized>(
    document: &T,
    from: u64,
    end: u64,
    key: &[u8],
) -> Option<Stretch> {
    let value = dictionary_value(
        document,
        from,
        i64::try_from(end.saturating_sub(from)).ok()?,
        key,
    )?;
    if document.byte(value.at)? != b'/' {
        return None;
    }
    let start = value.at.saturating_add(1);
    let mut at = start;
    while at < end && !ends_a_name(document.byte(at)?) {
        at = at.saturating_add(1);
    }
    Some(Stretch {
        at: start,
        length: at.saturating_sub(start),
    })
}

const fn ends_a_name(byte: u8) -> bool {
    matches!(
        byte,
        0 | b'\t'
            | b'\n'
            | 0x0c
            | b'\r'
            | b' '
            | b'('
            | b')'
            | b'<'
            | b'>'
            | b'['
            | b']'
            | b'{'
            | b'}'
            | b'/'
            | b'%'
    )
}

#[cfg(test)]
mod tests {
    use super::StatedEncryption;
    use crate::pdf::object_dictionary::HintTable;
    use crate::pdf::objects::object_id;
    use crate::pdf::searchable::Searchable;

    const END: &str = "/Encrypt 5 0 R /ID [<05>] startxref 0 %%EOF";

    fn stated(before_the_hint_table: &str, between: usize) -> (Option<u32>, Option<Vec<u8>>) {
        let head = format!("{before_the_hint_table}{}", " ".repeat(between));
        let document = format!("{head}{}{END}", " ".repeat(4096));
        let document = document.as_bytes();
        let mut stated = StatedEncryption::at_the_end_of(document);
        let hint_table = HintTable {
            at: head.as_bytes().length(),
        };
        stated.replace_by_the_trailer_before(hint_table, document);
        (stated.handler_id, stated.document_id)
    }

    #[test]
    fn each_of_what_is_named_before_the_hint_table_replaces_what_the_end_names() {
        for (before, handler, id) in [
            ("/Encrypt 7 0 R /ID [<07>]", 7, 7),
            ("/Encrypt 7 0 R", 7, 5),
            ("/Encrypt no reference /ID [<07>]", 5, 7),
            ("/ID [<07>]", 5, 5),
            ("", 5, 5),
        ] {
            assert_eq!(
                stated(before, 0),
                (Some(object_id(handler, 0)), Some(vec![id])),
                "{before}"
            );
        }
    }

    #[test]
    fn the_last_1024_bytes_before_the_hint_table_are_read() {
        let named = "/Encrypt 7 0 R";
        let all_but_what_is_named = 1024 - named.len();
        for (between, handler) in [
            (all_but_what_is_named, 7),
            (all_but_what_is_named.saturating_add(1), 5),
        ] {
            let (handler_id, _) = stated(named, between);
            assert_eq!(handler_id, Some(object_id(handler, 0)), "{between}");
        }
    }
}

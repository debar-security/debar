use crate::pdf::ciphers::Method;
use crate::pdf::searchable::Searchable;
use crate::pdf::security_handler::{name_value, starts_with};
use crate::pdf::syntax::{Given, Token, dictionary_walked_in};
use crate::pdf::tokens::dictionary_value;

const CRYPT_FILTERS_KEY: &[u8] = b"/CF";
const METHOD_KEY: &[u8] = b"/CFM";
const PARAMETERS_KEY: &[u8] = b"/DecodeParms";
const SHORT_PARAMETERS_KEY: &[u8] = b"/DP";
const NAME_OF_A_CRYPT_FILTER_KEY: &[u8] = b"Name";
const FEWEST_BYTES_FROM_THE_PARAMETERS_ON: u64 = 5;
const MOST_NAMES_HELD: usize = 128;
const MOST_BYTES_HELD_OF_A_NAME: usize = 128;
const MOST_BYTES_UP_TO_A_METHOD: u64 = 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CryptFilters {
    pub encryption_start: u64,
    pub encryption_end: u64,
    pub are_listed: bool,
}

#[derive(Debug, Clone, Copy)]
pub struct StreamObject {
    pub start: u64,
    pub dictionary_length: u64,
    pub size: u64,
}

impl CryptFilters {
    pub fn named<T: Searchable + ?Sized>(self, document: &T) -> NamedCryptFilters {
        self.listed_from(document)
            .map_or_else(NamedCryptFilters::default, |filters| {
                NamedCryptFilters::read_in(document, filters, self.encryption_end)
            })
    }

    fn listed_from<T: Searchable + ?Sized>(self, document: &T) -> Option<u64> {
        let length = i64::try_from(self.encryption_end.saturating_sub(self.encryption_start)).ok();
        length
            .filter(|_| self.are_listed)
            .and_then(|length| {
                dictionary_value(document, self.encryption_start, length, CRYPT_FILTERS_KEY)
            })
            .map(|filters| filters.at)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamedCryptFilters {
    in_order_of_their_bytes: Vec<Named>,
    are_all_held: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Named {
    name: Vec<u8>,
    place: usize,
    method: Method,
}

impl Default for NamedCryptFilters {
    fn default() -> Self {
        Self {
            in_order_of_their_bytes: Vec::new(),
            are_all_held: true,
        }
    }
}

impl NamedCryptFilters {
    fn read_in<T: Searchable + ?Sized>(document: &T, from: u64, end: u64) -> Self {
        let mut named = Self::default();
        let mut name = Vec::new();
        let mut method_key = 0;
        let mut at = from;
        while let Some(start) = document.find_byte(b'/', at, end) {
            at = start.saturating_add(1);
            read_up_to_the_next_mark(document, start, end, MOST_BYTES_HELD_OF_A_NAME, &mut name);
            if method_key < start {
                method_key = document.find(METHOD_KEY, start, end).unwrap_or(end);
            }
            let (Ok(among) | Err(among)) = named
                .in_order_of_their_bytes
                .binary_search_by(|held| held.name.as_slice().cmp(&name));
            let place = named.in_order_of_their_bytes.len();
            let is_held = named
                .in_order_of_their_bytes
                .get(among)
                .is_some_and(|held| held.name.starts_with(&name));
            if is_held {
                continue;
            }
            if place == MOST_NAMES_HELD {
                named.are_all_held = false;
                break;
            }
            named.in_order_of_their_bytes.insert(
                among,
                Named {
                    name: name.clone(),
                    place,
                    method: method_given_at(
                        document,
                        method_key,
                        end.min(method_key.saturating_add(MOST_BYTES_UP_TO_A_METHOD)),
                    ),
                },
            );
        }
        named
    }

    pub fn method_the_parameters_name<T: Searchable + ?Sized>(
        &self,
        document: &T,
        object: StreamObject,
    ) -> Method {
        let mut method = Method::Identity;
        let Some(parameters) = parameters_opened_in(document, object) else {
            return method;
        };
        let end = object.start.saturating_add(object.size);
        let mut name = Vec::new();
        let is_closed = dictionary_walked_in(document, parameters, end, &mut |key, value| {
            if key.is(NAME_OF_A_CRYPT_FILTER_KEY)
                && matches!(value.given, Given::InPlace(Token::Name(_)))
            {
                let most = MOST_BYTES_HELD_OF_A_NAME.saturating_add(1);
                read_up_to_the_next_mark(document, value.at, end, most, &mut name);
                method = self.method_of(&name).unwrap_or(method);
            }
        });
        if is_closed { method } else { Method::Identity }
    }

    fn method_of(&self, name: &[u8]) -> Option<Method> {
        let compared = name.get(..MOST_BYTES_HELD_OF_A_NAME).unwrap_or(name);
        let (_, from_it_on) = self.in_order_of_their_bytes.split_at_checked(
            self.in_order_of_their_bytes
                .partition_point(|held| held.name.as_slice() < compared),
        )?;
        let so_named = from_it_on.partition_point(|held| held.name.starts_with(compared));
        let first = from_it_on
            .iter()
            .take(so_named)
            .min_by_key(|held| held.place);
        match first {
            Some(held) if compared.len() == name.len() => Some(held.method),
            None if self.are_all_held => None,
            Some(_) | None => Some(Method::Refused),
        }
    }
}

fn method_given_at<T: Searchable + ?Sized>(document: &T, key: u64, end: u64) -> Method {
    let Some(method) = name_value(document, key, end, METHOD_KEY) else {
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

fn parameters_opened_in<T: Searchable + ?Sized>(document: &T, object: StreamObject) -> Option<u64> {
    let length = i64::try_from(object.dictionary_length).ok()?;
    let value = dictionary_value(document, object.start, length, PARAMETERS_KEY)
        .or_else(|| dictionary_value(document, object.start, length, SHORT_PARAMETERS_KEY))?;
    let end = value.at.saturating_add(u64::try_from(value.left).ok()?);
    document
        .find_byte(b'<', value.at, end)
        .filter(|opened| end.saturating_sub(*opened) >= FEWEST_BYTES_FROM_THE_PARAMETERS_ON)
}

fn read_up_to_the_next_mark<T: Searchable + ?Sized>(
    document: &T,
    at: u64,
    end: u64,
    most: usize,
    name: &mut Vec<u8>,
) {
    name.clear();
    let mut next = at;
    while name.len() < most
        && next < end
        && let Some(byte) = document.byte(next)
        && (next == at || !matches!(byte, b'/' | b'>' | 0))
    {
        name.push(byte);
        next = next.saturating_add(1);
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::arithmetic_side_effects)]

    use super::*;
    use crate::pdf::two_way_search::Stretch;

    const ENCRYPTION: &str = "<< /V 4 /CF << /Fast << /CFM /V2 >> /None << /CFM /None >> /StdCF << /CFM /AESV2 >> >> /StmF /StdCF /EncryptMetadata false >>";

    fn listed_in(text: &str) -> CryptFilters {
        CryptFilters {
            encryption_start: 0,
            encryption_end: u64::try_from(text.len()).unwrap_or(u64::MAX),
            are_listed: true,
        }
    }

    fn method_for(dictionary: &str, crypt_filters: CryptFilters) -> Method {
        let text = [ENCRYPTION, dictionary].concat();
        let length = |text: &str| u64::try_from(text.len()).unwrap_or(u64::MAX);
        crypt_filters
            .named(text.as_bytes())
            .method_the_parameters_name(
                text.as_bytes(),
                StreamObject {
                    start: length(ENCRYPTION),
                    dictionary_length: length(dictionary),
                    size: length(dictionary),
                },
            )
    }

    #[test]
    fn the_method_is_the_one_of_the_last_crypt_filter_named_that_is_listed() {
        for (dictionary, method) in [
            ("<</Filter/Crypt>>", Method::Identity),
            ("<</DecodeParms <</Name/Fast>>>>", Method::Rc4),
            ("<</DP <</Name/StdCF>>>>", Method::AesWithAnObjectKey),
            ("<</DecodeParms <</Name/None>>>>", Method::Refused),
            ("<</DecodeParms <</Name/Gone>>>>", Method::Identity),
            ("<</DecodeParms <</Name/Identity>>>>", Method::Identity),
            (
                "<</DecodeParms <</Name/Fast/Name/StdCF>>>>",
                Method::AesWithAnObjectKey,
            ),
            ("<</DecodeParms <</Name/Fast/Name/Gone>>>>", Method::Rc4),
            (
                "<</DecodeParms <</Name(Fast)/Other/Fast>>>>",
                Method::Identity,
            ),
            (
                "<</DecodeParms <</Deeper<</Name/Fast>>>>>>",
                Method::Identity,
            ),
            ("<</DecodeParms [null <</Name/Fast>>]>>", Method::Rc4),
            ("<</DecodeParms <</#4eame/Fast>>>>", Method::Rc4),
            ("<</DecodeParms <</Name/F#61st>>>>", Method::Identity),
            ("<</DecodeParms 3 0 R>>", Method::Identity),
        ] {
            assert_eq!(
                method_for(dictionary, listed_in(ENCRYPTION)),
                method,
                "{dictionary}"
            );
        }
    }

    fn searched_for(filters: CryptFilters, document: &[u8], name: Stretch) -> Option<Method> {
        let end = filters.encryption_end;
        let named = name.found_again(document, filters.listed_from(document)?, end)?;
        Some(
            document
                .find(METHOD_KEY, named, end)
                .map_or(Method::Refused, |key| method_given_at(document, key, end)),
        )
    }

    fn listed_after(name: &str, list: &str) -> (Option<Method>, Option<Method>) {
        let text = [name, "/CF ", list].concat();
        let crypt_filters = CryptFilters {
            encryption_start: u64::try_from(name.len()).unwrap_or(u64::MAX),
            ..listed_in(&text)
        };
        let sought = Stretch {
            at: 0,
            length: crypt_filters.encryption_start,
        };
        (
            crypt_filters
                .named(text.as_bytes())
                .method_of(name.as_bytes()),
            searched_for(crypt_filters, text.as_bytes(), sought),
        )
    }

    #[test]
    fn a_name_has_the_method_a_search_of_the_whole_list_finds() {
        const PIECES: [&str; 12] = [
            "/",
            "/A",
            "/Ab",
            "/A ",
            "/CFM/V2",
            "/CFM /AESV2",
            "/CFM/None",
            "/CFM",
            ">>",
            " ",
            "\0",
            "%\n",
        ];
        const NAMES: [&str; 8] = ["/", "/A", "/A ", "/Ab", "/Abc", "/ ", "/CFM", "/V"];
        for first in PIECES {
            for second in PIECES {
                for third in PIECES {
                    for last in PIECES {
                        let list = [first, second, third, last, "/V2 "].concat();
                        for name in NAMES {
                            let (held, searched) = listed_after(name, &list);
                            assert_eq!(held, searched, "{name:?} in {list:?}");
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn a_filter_beyond_what_is_held_of_a_list_is_refused_and_the_ones_before_are_not() {
        let listing = |others: usize| {
            (0..others).fold(String::from("/First/CFM/V2"), |list, other| {
                list + &format!("/N{other:03}")
            }) + "/Last/CFM/V2"
        };
        let (last_held, first_left_out) = (MOST_NAMES_HELD - 4, MOST_NAMES_HELD - 3);
        for (name, others, method) in [
            ("/Last", last_held, Some(Method::Rc4)),
            ("/Gone", last_held, None),
            ("/Last", first_left_out, Some(Method::Refused)),
            ("/Gone", first_left_out, Some(Method::Refused)),
            ("/First", first_left_out, Some(Method::Rc4)),
        ] {
            assert_eq!(
                listed_after(name, &listing(others)).0,
                method,
                "{name} {others}"
            );
        }
    }

    #[test]
    fn a_name_longer_than_what_is_held_of_one_is_refused_unless_none_starts_like_it() {
        let named = |length: usize| format!("/{}", "a".repeat(length - 1));
        let list = |length: usize| named(length) + "/CFM/V2";
        let most = MOST_BYTES_HELD_OF_A_NAME;
        for (name, list, method) in [
            (named(most), list(most), Some(Method::Rc4)),
            (named(most), list(most + 9), Some(Method::Rc4)),
            (named(most + 9), list(most + 9), Some(Method::Refused)),
            (named(most + 9), list(most - 1), None),
        ] {
            assert_eq!(listed_after(&name, &list).0, method, "{name} in {list}");
        }
    }

    #[test]
    fn a_method_far_behind_its_key_is_refused() {
        let far = usize::try_from(MOST_BYTES_UP_TO_A_METHOD).unwrap_or(usize::MAX);
        for (spaces, method) in [(far / 2, Method::Rc4), (far, Method::Refused)] {
            let list = format!("/Far/CFM{}/V2", " ".repeat(spaces));
            assert_eq!(listed_after("/Far", &list).0, Some(method), "{spaces}");
        }
    }

    #[test]
    fn an_encryption_with_one_cipher_for_all_lists_no_crypt_filter() {
        let one_for_all = CryptFilters {
            are_listed: false,
            ..listed_in(ENCRYPTION)
        };
        assert_eq!(
            method_for("<</DecodeParms <</Name/Fast>>>>", one_for_all),
            Method::Identity
        );
    }
}

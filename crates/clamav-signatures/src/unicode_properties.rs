use debar_image::{PropertyFamily, Shorthand, WrittenForm, WrittenProperty};

use crate::regular_expression_classes::ByteClass;
use crate::regular_expression_written_bytes::WrittenBytes;
use crate::unicode_property_values::{ByteRanges, PROPERTIES, SCRIPTS};

const ANY: &[u8] = b"any";
const CASED_LETTERS: &[u8] = b"l&";
const LONGEST_NAME: usize = 49;
const BIDIRECTIONAL_PREFIX: &[u8] = b"bidi";

#[derive(Clone, Copy, PartialEq, Eq)]
enum ScriptProperty {
    Script,
    ScriptExtensions,
}

#[must_use]
pub fn property_named(text: &[u8], caseless: bool, written_negated: bool) -> Option<WrittenBytes> {
    let written: Vec<u8> = text
        .iter()
        .filter(|byte| !matches!(byte, b'_' | b'-' | b' ' | b'\t'..=b'\r'))
        .map(u8::to_ascii_lowercase)
        .collect();
    let (negated, name) = match written.split_first() {
        Some((b'^', name)) => (true, name),
        _ => (false, written.as_slice()),
    };
    if name.len() > LONGEST_NAME {
        return None;
    }
    let name = match name {
        b"lu" | b"ll" | b"lt" if caseless => CASED_LETTERS,
        _ => name,
    };
    if name == ANY {
        return Some(if negated == written_negated {
            WrittenBytes {
                bytes: ByteClass::default().complement(),
                form: Some(WrittenForm::Shorthand(Shorthand::AnyByte)),
            }
        } else {
            WrittenBytes::from(ByteClass::default())
        });
    }
    let found = match name.iter().position(|byte| matches!(byte, b':' | b'=')) {
        None => {
            script(name, ScriptProperty::ScriptExtensions).or_else(|| property_of_one_name(name))
        }
        Some(separator) => {
            let value = name.get(separator.saturating_add(1)..)?;
            match name.get(..separator)? {
                b"bidiclass" | b"bc" => {
                    property_of_one_name(&[BIDIRECTIONAL_PREFIX, value].concat())
                }
                b"script" | b"sc" => script(value, ScriptProperty::Script),
                b"scriptextensions" | b"scx" => script(value, ScriptProperty::ScriptExtensions),
                _ => None,
            }
        }
    }?;
    Some(found.written(negated != written_negated))
}

#[must_use]
pub fn property_of_one_name(name: &[u8]) -> Option<UnicodeProperty> {
    let place = PROPERTIES
        .iter()
        .position(|(_, names, _)| is_among(name, names))?;
    let (family, _, ranges) = PROPERTIES.get(place)?;
    Some(UnicodeProperty {
        family: *family,
        value: u16::try_from(place).ok()?,
        bytes: ByteClass::of_ranges(ranges),
    })
}

pub struct UnicodeProperty {
    pub family: PropertyFamily,
    pub value: u16,
    pub bytes: ByteClass,
}

impl UnicodeProperty {
    #[must_use]
    pub fn written(&self, negated: bool) -> WrittenBytes {
        WrittenBytes {
            bytes: if negated {
                self.bytes.complement()
            } else {
                self.bytes
            },
            form: Some(WrittenForm::Property(WrittenProperty {
                family: self.family,
                value: self.value,
                negated,
            })),
        }
    }
}

fn is_among(name: &[u8], names: &str) -> bool {
    names
        .split_ascii_whitespace()
        .any(|known| known.as_bytes() == name)
}

fn script(name: &[u8], property: ScriptProperty) -> Option<UnicodeProperty> {
    let place = SCRIPTS
        .iter()
        .position(|(names, _, _)| is_among(name, names))?;
    let (_, own, by_extension) = SCRIPTS.get(place)?;
    let by_extension: ByteRanges = match property {
        ScriptProperty::Script => &[],
        ScriptProperty::ScriptExtensions => by_extension,
    };
    Some(UnicodeProperty {
        family: PropertyFamily::Script,
        value: u16::try_from(place).ok()?,
        bytes: ByteClass::of_ranges(own).joined_with(&ByteClass::of_ranges(by_extension)),
    })
}

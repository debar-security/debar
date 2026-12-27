use std::hash::{Hash, Hasher};

use debar_matching::{DecodingWork, WorkMeter};
use sha2::{Digest as _, Sha256};

use crate::pdf::document::DocumentBytes;
use crate::pdf::named_filters::NamedFilters;
use crate::pdf::objects::{Home, Mark, Marks, ObjectTable, PdfObject, StreamBounds};
use crate::pdf::searchable::Searchable;
use crate::pdf::stream_length::declared_length;

const DIGEST_BYTES: usize = 32;
const BYTES_A_DIGEST_IS_PADDED_WITH: u64 = 72;

const DUMPED_FOR: [Mark; 9] = [
    Mark::Contents,
    Mark::Flate,
    Mark::Dct,
    Mark::AsciiHex,
    Mark::Ascii85,
    Mark::EmbeddedFile,
    Mark::JavaScript,
    Mark::OpenAction,
    Mark::LaunchAction,
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractedAs {
    pub part: PartOfAnObject,
    pub is_a_content: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum PartOfAnObject {
    Nothing,
    ItsStream(StreamOfAnObject),
    ItsScripts(TextOfAnObject),
    AllOfIt(TextOfAnObject),
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct StreamOfAnObject {
    pub id: u32,
    pub dictionary_start: u64,
    pub dictionary_length: u64,
    pub start: u64,
    pub length: u64,
    pub filters: NamedFilters,
    pub filters_before_a_key_repeats_them: usize,
    pub names_its_own_cipher: bool,
    pub is_an_embedded_file: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct TextOfAnObject {
    pub id: u32,
    pub start: u64,
    pub size: u64,
    pub home: Home,
}

impl ExtractedAs {
    pub fn at_its_turn(index: usize, table: &ObjectTable, document: &DocumentBytes<'_>) -> Self {
        table.get(index).map_or(
            Self {
                part: PartOfAnObject::Nothing,
                is_a_content: false,
            },
            |object| Self {
                part: part_of(index, object, table, document),
                is_a_content: object.marks.has(Mark::Contents),
            },
        )
    }

    pub fn kept(&self, work: &WorkMeter) -> KeptExtractedAs {
        KeptExtractedAs {
            part: self.part.digest(work),
            is_a_content: self.is_a_content,
        }
    }
}

fn part_of(
    index: usize,
    object: &PdfObject,
    table: &ObjectTable,
    document: &DocumentBytes<'_>,
) -> PartOfAnObject {
    if !is_extracted_with(object.marks) {
        return PartOfAnObject::Nothing;
    }
    if object.home == Home::Document
        && object.marks.has(Mark::Stream)
        && let Some(stream) = object.stream
    {
        return PartOfAnObject::ItsStream(stream_of(index, object, stream, table, document));
    }
    let text = TextOfAnObject {
        id: object.id,
        start: object.start,
        size: object.size,
        home: object.home,
    };
    if object.marks.has(Mark::JavaScript) {
        PartOfAnObject::ItsScripts(text)
    } else {
        PartOfAnObject::AllOfIt(text)
    }
}

fn is_extracted_with(marks: Marks) -> bool {
    if marks.has(Mark::Uri) {
        return false;
    }
    let raw_stream = marks.has(Mark::Stream) && !marks.has(Mark::HasFilters);
    if !raw_stream && !marks.any_of(&DUMPED_FOR) {
        return false;
    }
    !marks.has(Mark::Image) || marks.has(Mark::Dct)
}

fn stream_of(
    index: usize,
    object: &PdfObject,
    stream: StreamBounds,
    table: &ObjectTable,
    document: &DocumentBytes<'_>,
) -> StreamOfAnObject {
    let dictionary_length = stream.start.saturating_sub(object.start);
    let declared = declared_length(document, table, index, object.start, dictionary_length);
    StreamOfAnObject {
        id: object.id,
        dictionary_start: object.start,
        dictionary_length,
        start: stream.start,
        length: length_of_a_stream(object, stream, declared, document),
        filters: object.filters.clone(),
        filters_before_a_key_repeats_them: object.filters_without_repeated_keys().len(),
        names_its_own_cipher: object.marks.has(Mark::Crypt),
        is_an_embedded_file: object.marks.has(Mark::EmbeddedFile),
    }
}

fn length_of_a_stream(
    object: &PdfObject,
    stream: StreamBounds,
    declared: u64,
    document: &DocumentBytes<'_>,
) -> u64 {
    let mut length = declared.min(stream.size);
    if !object.marks.has(Mark::Flate) && length == 0 {
        length = stream.size;
        let mut last = object.start.saturating_add(stream.size).checked_sub(1);
        if length > 0 {
            match last.and_then(|at| document.byte(at)) {
                Some(b'\n') => {
                    last = last.and_then(|at| at.checked_sub(1));
                    length = length.saturating_sub(1);
                    if length > 0 && last.and_then(|at| document.byte(at)) == Some(b'\r') {
                        length = length.saturating_sub(1);
                    }
                }
                Some(b'\r') => length = length.saturating_sub(1),
                _ => {}
            }
        }
    } else if stream.size > length.saturating_add(2) {
        length = stream.size;
    }
    if length == 0 {
        length = stream.size;
    }
    length
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DigestOfAPart([u8; DIGEST_BYTES]);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeptExtractedAs {
    pub part: Option<DigestOfAPart>,
    pub is_a_content: bool,
}

impl KeptExtractedAs {
    pub fn is_of_the_same_part(&self, now: &Self) -> bool {
        self.part == now.part
    }
}

impl PartOfAnObject {
    fn digest(&self, work: &WorkMeter) -> Option<DigestOfAPart> {
        if *self == Self::Nothing {
            return None;
        }
        let mut digesting = Digesting {
            sha256: Sha256::new(),
            bytes: 0,
        };
        self.hash(&mut digesting);
        work.charge_decoding(DecodingWork::CheckedBySha256 {
            bytes: digesting
                .bytes
                .saturating_add(BYTES_A_DIGEST_IS_PADDED_WITH),
        });
        Some(DigestOfAPart(digesting.sha256.finalize().into()))
    }
}

struct Digesting {
    sha256: Sha256,
    bytes: u64,
}

impl Hasher for Digesting {
    fn write(&mut self, bytes: &[u8]) {
        self.sha256.update(bytes);
        self.bytes = self
            .bytes
            .saturating_add(u64::try_from(bytes.len()).unwrap_or(u64::MAX));
    }

    fn finish(&self) -> u64 {
        let digest: [u8; DIGEST_BYTES] = self.sha256.clone().finalize().into();
        digest
            .first_chunk()
            .map_or(0, |first| u64::from_le_bytes(*first))
    }
}

#[cfg(test)]
mod tests {
    use debar_matching::WorkMeter;

    use super::{ExtractedAs, PartOfAnObject, StreamOfAnObject, TextOfAnObject};
    use crate::pdf::named_filters::NamedFilters;
    use crate::pdf::objects::{Filter, Home};

    fn filters(named: &[Filter]) -> NamedFilters {
        let mut filters = NamedFilters::default();
        for filter in named {
            filters.add_unless_full(*filter);
        }
        filters
    }

    fn each_stream_that_differs_in_one_thing(stream: &StreamOfAnObject) -> Vec<StreamOfAnObject> {
        let StreamOfAnObject {
            id,
            dictionary_start,
            dictionary_length,
            start,
            length,
            filters: _,
            filters_before_a_key_repeats_them,
            names_its_own_cipher,
            is_an_embedded_file,
        } = *stream;
        let as_it_is = || stream.clone();
        vec![
            StreamOfAnObject {
                id: !id,
                ..as_it_is()
            },
            StreamOfAnObject {
                dictionary_start: !dictionary_start,
                ..as_it_is()
            },
            StreamOfAnObject {
                dictionary_length: !dictionary_length,
                ..as_it_is()
            },
            StreamOfAnObject {
                start: !start,
                ..as_it_is()
            },
            StreamOfAnObject {
                length: !length,
                ..as_it_is()
            },
            StreamOfAnObject {
                filters: filters(&[]),
                ..as_it_is()
            },
            StreamOfAnObject {
                filters: filters(&[Filter::Flate, Filter::AsciiHex]),
                ..as_it_is()
            },
            StreamOfAnObject {
                filters: filters(&[Filter::AsciiHex, Filter::Flate, Filter::Flate]),
                ..as_it_is()
            },
            StreamOfAnObject {
                filters_before_a_key_repeats_them: !filters_before_a_key_repeats_them,
                ..as_it_is()
            },
            StreamOfAnObject {
                names_its_own_cipher: !names_its_own_cipher,
                ..as_it_is()
            },
            StreamOfAnObject {
                is_an_embedded_file: !is_an_embedded_file,
                ..as_it_is()
            },
        ]
    }

    fn each_text_that_differs_in_one_thing(text: &TextOfAnObject) -> Vec<TextOfAnObject> {
        let TextOfAnObject {
            id,
            start,
            size,
            home: _,
        } = *text;
        let as_it_is = || text.clone();
        vec![
            TextOfAnObject {
                id: !id,
                ..as_it_is()
            },
            TextOfAnObject {
                start: !start,
                ..as_it_is()
            },
            TextOfAnObject {
                size: !size,
                ..as_it_is()
            },
            TextOfAnObject {
                home: Home::ObjectStream(0),
                ..as_it_is()
            },
            TextOfAnObject {
                home: Home::ObjectStream(1),
                ..as_it_is()
            },
        ]
    }

    #[test]
    fn whatever_differs_in_how_an_object_is_extracted_is_told_from_what_is_kept_of_it() {
        let stream = StreamOfAnObject {
            id: 5,
            dictionary_start: 100,
            dictionary_length: 60,
            start: 170,
            length: 900,
            filters: filters(&[Filter::AsciiHex, Filter::Flate]),
            filters_before_a_key_repeats_them: 2,
            names_its_own_cipher: false,
            is_an_embedded_file: false,
        };
        let text = TextOfAnObject {
            id: 5,
            start: 100,
            size: 1000,
            home: Home::Document,
        };
        let mut parts = vec![PartOfAnObject::Nothing];
        parts.extend(
            [
                vec![stream.clone()],
                each_stream_that_differs_in_one_thing(&stream),
            ]
            .concat()
            .into_iter()
            .map(PartOfAnObject::ItsStream),
        );
        for text in [
            vec![text.clone()],
            each_text_that_differs_in_one_thing(&text),
        ]
        .concat()
        {
            parts.push(PartOfAnObject::ItsScripts(text.clone()));
            parts.push(PartOfAnObject::AllOfIt(text));
        }
        let every_way: Vec<ExtractedAs> = parts
            .into_iter()
            .flat_map(|part| {
                [false, true].map(|is_a_content| ExtractedAs {
                    part: part.clone(),
                    is_a_content,
                })
            })
            .collect();
        let work = WorkMeter::unlimited();
        let kept: Vec<_> = every_way.iter().map(|way| way.kept(&work)).collect();

        for (way, kept_of_it) in every_way.iter().zip(&kept) {
            for (another, kept_of_the_other) in every_way.iter().zip(&kept) {
                assert_eq!(
                    kept_of_it == kept_of_the_other,
                    way == another,
                    "{way:?} and {another:?}"
                );
                assert_eq!(
                    kept_of_it.is_of_the_same_part(kept_of_the_other),
                    way.part == another.part,
                    "{way:?} and {another:?}"
                );
            }
        }
    }
}

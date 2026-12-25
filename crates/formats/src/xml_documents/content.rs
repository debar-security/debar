use crate::module::ObjectWindow;
use crate::xml::names::{Name, NameHash};
use crate::xml::strict::Attribute;
use crate::xml_documents::Language;

const ATTRIBUTES_THE_REFERENCE_READS: u32 = 20;
const SETTINGS_OF_AN_ELEMENT_TOLD_APART: usize = 4;
const FEWEST_BYTES_OF_AN_ATTRIBUTE_THAT_MAY_BE_CONTENT: u64 = 64;
const NAMES_OF_OTHER_TRANSFER_ENCODINGS: [&[u8]; 3] = [b"none", b"package", b"quoted-printable"];
const LEFT_ALONE_IN_WORD_AND_EXCEL: [&[u8]; 2] = [b"fonts", b"styles"];
const LEFT_ALONE_IN_HANGUL: [&[u8]; 9] = [
    b"facenamelist",
    b"borderfilllist",
    b"charshapelist",
    b"tabdeflist",
    b"numberinglist",
    b"parashapelist",
    b"stylelist",
    b"compatibledocument",
    b"body",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Content {
    OfficeBinary,
    PackagePart,
    Drawing,
    HangulBinary,
    HangulScript,
    PdfChunk,
    Picture,
    PictureOfNoSaidType,
    DeclaredAsBase64,
    PerhapsBase64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum DeclaredEncoding {
    #[default]
    None,
    Base64,
    Other,
}

#[derive(Debug, Clone, Copy)]
enum Setting {
    Encoding(DeclaredEncoding),
    Compressed { said_oddly: bool, compressed: bool },
}

#[derive(Debug, Clone, Copy)]
struct Said {
    prefix: Option<NameHash>,
    setting: Setting,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct Declared {
    attributes: u32,
    said: [Option<Said>; SETTINGS_OF_AN_ELEMENT_TOLD_APART],
    pub encoding: DeclaredEncoding,
    pub compressed: bool,
    pub oddly: bool,
    transferred_in_base64: Option<bool>,
    a_picture: bool,
}

#[derive(Debug, Clone, Copy)]
pub struct ContentOfAnAttribute {
    pub content: Content,
    pub window: ObjectWindow,
}

impl Declared {
    pub fn note(
        &mut self,
        language: Language,
        attribute: &Attribute,
    ) -> Option<ContentOfAnAttribute> {
        self.attributes = self.attributes.saturating_add(1);
        match language {
            Language::WordAndExcel => {
                let content = if attribute.name.local.is_in_any_case(b"gfxdata") {
                    Content::Drawing
                } else if attribute.value.length >= FEWEST_BYTES_OF_AN_ATTRIBUTE_THAT_MAY_BE_CONTENT
                {
                    Content::PerhapsBase64
                } else {
                    return None;
                };
                return Some(ContentOfAnAttribute {
                    content,
                    window: attribute.value,
                });
            }
            Language::Hangul => self.note_a_setting(attribute),
            Language::DataPackage => self.note_a_transfer(attribute),
        }
        None
    }

    fn note_a_setting(&mut self, attribute: &Attribute) {
        let name = &attribute.name.local;
        let value = &attribute.short_value;
        let setting = if name.is(b"Encoding") {
            Setting::Encoding(if value.is(b"Base64") {
                DeclaredEncoding::Base64
            } else {
                DeclaredEncoding::Other
            })
        } else if name.is(b"Compress") {
            Setting::Compressed {
                said_oddly: !value.is(b"true") && !value.is(b"false"),
                compressed: !value.is(b"false"),
            }
        } else {
            self.oddly |= value.is_in_any_case(b"base64");
            return;
        };
        let place = self.said.iter_mut().find(|said| said.is_none());
        if self.attributes > ATTRIBUTES_THE_REFERENCE_READS {
            self.oddly = true;
        } else if let Some(place) = place {
            *place = Some(Said {
                prefix: attribute.name.prefix,
                setting,
            });
        } else {
            self.oddly = true;
        }
    }

    fn note_a_transfer(&mut self, attribute: &Attribute) {
        let name = &attribute.name.local;
        let value = &attribute.short_value;
        if value.is_in_any_case(b"base64") {
            self.transferred_in_base64 = Some(true);
        } else if name.is_in_any_case(b"transferencoding") {
            if NAMES_OF_OTHER_TRANSFER_ENCODINGS
                .iter()
                .any(|other| value.is_in_any_case(other))
            {
                self.transferred_in_base64 = Some(false);
            } else {
                self.a_picture = true;
            }
        } else if name.is_in_any_case(b"contenttype") {
            self.a_picture |= value.starts_with(b"image/");
        }
    }

    pub fn settle<E>(
        &mut self,
        mut is_declared: impl FnMut(NameHash) -> Result<bool, E>,
    ) -> Result<(), E> {
        let mut encodings_said = 0u32;
        for said in std::mem::take(&mut self.said).into_iter().flatten() {
            let is_read = said.prefix.map_or(Ok(true), &mut is_declared)?;
            self.oddly |= !is_read;
            match said.setting {
                Setting::Encoding(encoding) => {
                    encodings_said = encodings_said.saturating_add(1);
                    self.oddly |= encodings_said > 1 || encoding != DeclaredEncoding::Base64;
                    if is_read {
                        self.encoding = encoding;
                    }
                }
                Setting::Compressed {
                    said_oddly,
                    compressed,
                } => {
                    self.oddly |= said_oddly;
                    if is_read {
                        self.compressed = compressed;
                    }
                }
            }
        }
        Ok(())
    }
}

pub struct Found {
    pub content: Content,
    pub spelled_as_the_reference_reads_it: bool,
}

pub fn content_of(language: Language, name: &Name, declared: &Declared) -> Option<Found> {
    let local = &name.local;
    let (content, spelled_as_the_reference_reads_it) = match language {
        Language::WordAndExcel if local.is_in_any_case(b"bindata") => (Content::OfficeBinary, true),
        Language::WordAndExcel if local.is_in_any_case(b"binarydata") => {
            (Content::PackagePart, false)
        }
        Language::Hangul if local.is_in_any_case(b"bindata") => (Content::HangulBinary, true),
        Language::Hangul
            if local.is_in_any_case(b"scriptheader") || local.is_in_any_case(b"scriptsource") =>
        {
            (Content::HangulScript, true)
        }
        Language::DataPackage if local.is_in_any_case(b"chunk") => {
            (Content::PdfChunk, local.is(b"chunk"))
        }
        Language::DataPackage if declared.transferred_in_base64 == Some(true) => {
            (Content::DeclaredAsBase64, false)
        }
        Language::DataPackage
            if declared.transferred_in_base64.is_none()
                && (declared.a_picture || local.is_in_any_case(b"image")) =>
        {
            let content = if declared.a_picture {
                Content::Picture
            } else {
                Content::PictureOfNoSaidType
            };
            (content, false)
        }
        Language::WordAndExcel | Language::Hangul | Language::DataPackage => return None,
    };
    Some(Found {
        content,
        spelled_as_the_reference_reads_it,
    })
}

pub fn is_the_root_of(language: Language, name: &Name) -> bool {
    let roots: &[&[u8]] = match language {
        Language::WordAndExcel => &[b"worddocument", b"workbook", b"package"],
        Language::Hangul => &[b"hwpml"],
        Language::DataPackage => &[b"xdp"],
    };
    roots.iter().any(|root| name.local.is_in_any_case(root))
}

pub fn is_left_alone_by_the_reference(language: Language, name: &Name) -> bool {
    let left_alone: &[&[u8]] = match language {
        Language::WordAndExcel => &LEFT_ALONE_IN_WORD_AND_EXCEL,
        Language::Hangul => &LEFT_ALONE_IN_HANGUL,
        Language::DataPackage => &[],
    };
    left_alone
        .iter()
        .any(|left_alone| name.local.is_in_any_case(left_alone))
}

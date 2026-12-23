use crate::module::ObjectWindow;
use crate::xml::names::Name;
use crate::xml::strict::Attribute;
use crate::xml_documents::Language;

const ATTRIBUTES_THE_REFERENCE_READS: u32 = 20;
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
    DeclaredAsBase64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum DeclaredEncoding {
    #[default]
    None,
    Base64,
    Other,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct Declared {
    attributes: u32,
    pub encoding: DeclaredEncoding,
    pub compressed: bool,
    pub oddly: bool,
    transferred_in_base64: Option<bool>,
    a_picture: bool,
    pub drawing: Option<ObjectWindow>,
}

impl Declared {
    pub fn note(&mut self, language: Language, attribute: &Attribute) {
        self.attributes = self.attributes.saturating_add(1);
        let name = &attribute.name.local;
        let value = &attribute.short_value;
        match language {
            Language::WordAndExcel => {
                if name.is_in_any_case(b"gfxdata") {
                    self.drawing = Some(attribute.value);
                }
            }
            Language::Hangul => {
                if self.attributes > ATTRIBUTES_THE_REFERENCE_READS
                    || attribute.name.prefix.is_some()
                {
                    self.oddly = true;
                } else if name.is(b"Encoding") {
                    self.encoding = if value.is(b"Base64") {
                        DeclaredEncoding::Base64
                    } else {
                        self.oddly = true;
                        DeclaredEncoding::Other
                    };
                } else if name.is(b"Compress") {
                    self.compressed = !value.is(b"false");
                    self.oddly |= self.compressed && !value.is(b"true");
                }
            }
            Language::DataPackage => {
                if name.is_in_any_case(b"transferencoding") {
                    self.transferred_in_base64 = Some(value.is_in_any_case(b"base64"));
                } else if name.is_in_any_case(b"contenttype") {
                    self.a_picture = value.starts_with(b"image/");
                }
            }
        }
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
            (Content::Picture, false)
        }
        Language::WordAndExcel | Language::Hangul | Language::DataPackage => return None,
    };
    Some(Found {
        content,
        spelled_as_the_reference_reads_it,
    })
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

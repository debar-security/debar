use debar_formats::{
    EXCEL_XML_DOCUMENTS, FormatModule, HANGUL_XML_DOCUMENTS, ModuleError, WORD_XML_DOCUMENTS,
    XML_DATA_PACKAGES,
};
use debar_image::ObjectKind;

use crate::module_opened_alone::{Meters, Opened, opened_by};
use crate::xml_document::Language;

pub fn module_of(language: Language) -> (&'static dyn FormatModule, ObjectKind) {
    match language {
        Language::Word => (&WORD_XML_DOCUMENTS, ObjectKind::XmlWord),
        Language::Excel => (&EXCEL_XML_DOCUMENTS, ObjectKind::XmlSpreadsheet),
        Language::Hangul => (&HANGUL_XML_DOCUMENTS, ObjectKind::XmlHangul),
        Language::Package => (&XML_DATA_PACKAGES, ObjectKind::XmlDataPackage),
    }
}

pub fn opened(language: Language, file: Vec<u8>, meters: &Meters) -> Result<Opened, ModuleError> {
    let (module, kind) = module_of(language);
    opened_by(module, kind, file, meters)
}

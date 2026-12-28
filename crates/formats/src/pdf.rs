mod ciphers;
mod closed_literals;
mod cross_reference;
mod document;
mod document_flags;
mod document_parts;
mod document_seen_by_programs;
#[cfg(test)]
mod drawn_texts;
mod encryption;
mod encryption_settings;
mod end;
mod extraction;
mod file_key;
mod filter_chain;
mod filters;
mod javascript;
mod keyword_finders;
mod named_filters;
mod names;
mod object_dictionary;
mod object_members;
mod object_streams;
mod objects;
mod objects_by_the_format;
mod opening;
mod page_text;
mod parts_of_debar_alone;
mod past_the_count;
mod reading_by_the_format;
mod script_walk;
mod searchable;
mod security_handler;
mod settled_reading;
mod stream_length;
mod string_values;
mod syntax;
mod token_walk;
mod tokens;
mod trailer;
mod two_way_search;
mod walk_without_programs;

use debar_image::ObjectKind;

use crate::accounts::AccountsForItself;
use crate::context::ModuleContext;
use crate::formats::Format;
use crate::module::{FormatModule, ModuleError, PartSource, Stage};
use crate::object::Object;
use crate::pdf::document_parts::DocumentParts;
use crate::where_it_ends::WhereItEnds;

pub struct PdfDocuments;

pub static PDF_DOCUMENTS: PdfDocuments = PdfDocuments;

pub const FORMAT: Format = Format {
    name: "pdf",
    kinds: &CLAIMED_KINDS,
    found_inside: &[],
    opened_by: &[&PDF_DOCUMENTS],
    ends: WhereItEnds::WhereItsStructureEnds(end::end_of_a_document),
    marked_away_from_its_first_byte: None,
};

const CLAIMED_KINDS: [ObjectKind; 1] = [ObjectKind::Pdf];

impl FormatModule for PdfDocuments {
    fn kinds(&self) -> &[ObjectKind] {
        &CLAIMED_KINDS
    }

    fn stage(&self) -> Stage {
        Stage::AfterOwnBytes
    }

    fn accounts_for_itself(&self) -> AccountsForItself<'_> {
        AccountsForItself::NotYet { listed_as: "PDF" }
    }

    fn open<'o>(
        &self,
        object: Object<'o>,
        _context: &mut ModuleContext,
    ) -> Result<Box<dyn PartSource<'o> + 'o>, ModuleError> {
        Ok(Box::new(DocumentParts::Unopened(object)))
    }
}

pub const STREAM_DECODING_HELD_BYTES: usize =
    object_streams::READING_THROUGH_EVERY_FILTER_HELD_BYTES;

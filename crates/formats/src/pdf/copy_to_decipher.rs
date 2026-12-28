use debar_platform::input::InputError;

use crate::pdf::document::DocumentBytes;
use crate::pdf::objects::{Home, Mark, ObjectTable, PdfObject, StreamBounds};
use crate::pdf::searchable::Searchable;

const MOST_STREAMS_NAMED: usize = 1_024;
const NAMES_OF_STREAMS_THAT_TELL_OF_OTHERS: [&[u8]; 2] = [b"/ObjStm", b"/XRef"];
const IN_PLACE_OF_WHAT_IS_LEFT_OUT: &[u8] = b"\n";

#[derive(Default)]
pub struct NamedForTheirCryptFilters {
    starts: Vec<u64>,
    are_too_many: bool,
}

impl NamedForTheirCryptFilters {
    pub fn name_the_one_at(&mut self, start: u64) {
        if self.starts.last() == Some(&start) {
            return;
        }
        if self.starts.len() < MOST_STREAMS_NAMED {
            self.starts.push(start);
        } else {
            self.are_too_many = true;
        }
    }

    pub fn is_none(&self) -> bool {
        self.starts.is_empty()
    }
}

pub struct CopyToDecipher<'d, 'o> {
    pub document: &'d DocumentBytes<'o>,
    pub table: &'d ObjectTable,
    pub named: &'d NamedForTheirCryptFilters,
}

impl CopyToDecipher<'_, '_> {
    pub fn of_at_most(&self, most: u64) -> Result<Option<Vec<u8>>, InputError> {
        if self.named.are_too_many {
            return Ok(None);
        }
        let mut starts_named = self.named.starts.clone();
        starts_named.sort_unstable();
        let mut copy = Vec::new();
        let mut at = 0;
        let end = self.document.length();
        for object in self.table.objects() {
            let left_out = object
                .stream
                .filter(|_| object.home == Home::Document && object.start >= at)
                .filter(|stream| !self.is_needed(object, *stream, &starts_named));
            if left_out.is_none() {
                continue;
            }
            if !self.copied(at, object.start, most, &mut copy) {
                return Ok(None);
            }
            copy.extend_from_slice(IN_PLACE_OF_WHAT_IS_LEFT_OUT);
            at = object.start.saturating_add(object.size);
        }
        let is_whole = self.copied(at, end, most, &mut copy);
        self.document.take_failure()?;
        Ok(is_whole.then_some(copy))
    }

    fn is_needed(&self, object: &PdfObject, stream: StreamBounds, starts_named: &[u64]) -> bool {
        let holds_one_named = || {
            let first = starts_named.partition_point(|start| *start < object.start);
            starts_named
                .get(first)
                .is_some_and(|start| *start < object.start.saturating_add(object.size))
        };
        let tells_of_others = || {
            NAMES_OF_STREAMS_THAT_TELL_OF_OTHERS.iter().any(|name| {
                self.document
                    .find(name, object.start, stream.start)
                    .is_some()
            })
        };
        object.marks.has(Mark::Crypt) || holds_one_named() || tells_of_others()
    }

    fn copied(&self, from: u64, end: u64, most: u64, copy: &mut Vec<u8>) -> bool {
        let length = end.saturating_sub(from);
        let with_it = copy
            .as_slice()
            .length()
            .saturating_add(length)
            .saturating_add(IN_PLACE_OF_WHAT_IS_LEFT_OUT.length());
        let Some(more) = usize::try_from(length).ok().filter(|_| with_it <= most) else {
            return false;
        };
        copy.reserve_exact(more.saturating_add(IN_PLACE_OF_WHAT_IS_LEFT_OUT.len()));
        self.document.copy(from, length, copy);
        true
    }
}

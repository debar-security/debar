use crate::context::ModuleContext;
use crate::held_bytes::GrowingRoom;
use crate::zip::headers::Record;

const FIRST_CAPACITY: usize = 16;

pub struct ChargedRecords {
    records: Vec<Record>,
    charged: Option<GrowingRoom>,
}

pub struct ExtractedRecords {
    records: std::vec::IntoIter<Record>,
    _charged: Option<GrowingRoom>,
}

impl ChargedRecords {
    pub const fn new() -> Self {
        Self {
            records: Vec::new(),
            charged: None,
        }
    }

    #[must_use]
    pub fn pushed(&mut self, record: Record, context: &ModuleContext) -> bool {
        if self.records.len() == self.records.capacity() {
            let more = self.records.capacity().max(FIRST_CAPACITY);
            let bytes = u64::try_from(more)
                .unwrap_or(u64::MAX)
                .saturating_mul(u64::try_from(size_of::<Record>()).unwrap_or(u64::MAX));
            let charged = self
                .charged
                .get_or_insert_with(|| context.regenerated_reading().growing_room());
            if !charged.grown_by(bytes) {
                return false;
            }
            self.records.reserve_exact(more);
        }
        self.records.push(record);
        true
    }

    pub fn as_slice(&self) -> &[Record] {
        &self.records
    }

    pub fn len(&self) -> usize {
        self.records.len()
    }

    pub fn sort_by_offset(&mut self) {
        self.records.sort_by_key(|record| record.offset);
    }

    pub fn clear(&mut self) {
        self.records.clear();
    }

    pub fn extracted(self) -> ExtractedRecords {
        ExtractedRecords {
            records: self.records.into_iter(),
            _charged: self.charged,
        }
    }
}

impl Iterator for ExtractedRecords {
    type Item = Record;

    fn next(&mut self) -> Option<Record> {
        self.records.next()
    }
}

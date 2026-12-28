use std::ops::Range;

const STYLE_END_TAG_LENGTH: usize = b"</style>".len();

#[derive(Clone, Default)]
pub struct StyleText {
    from: Option<usize>,
    spans: Vec<Range<usize>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StyleEnd {
    Collected,
    BeforeItsStart,
}

impl StyleText {
    pub fn start_a_chunk(&mut self, in_a_style: bool) {
        self.spans.clear();
        if in_a_style {
            self.from = Some(0);
        }
    }

    pub fn go_on_in_the_chunk(&mut self) {
        self.spans.clear();
    }

    pub const fn begin_at(&mut self, at: usize) {
        self.from = Some(at);
    }

    pub const fn drop_since_the_last_append(&mut self) {
        self.from = None;
    }

    pub fn end_at(&mut self, acted_at: usize) -> StyleEnd {
        let Some(from) = self.from.take() else {
            return StyleEnd::Collected;
        };
        match acted_at.checked_sub(STYLE_END_TAG_LENGTH) {
            Some(end) if end >= from => {
                self.spans.push(from..end);
                StyleEnd::Collected
            }
            Some(_) | None => {
                self.spans.push(from..acted_at.max(from));
                StyleEnd::BeforeItsStart
            }
        }
    }

    pub fn end_a_chunk(&mut self, length: usize) -> StyleEnd {
        let Some(from) = self.from else {
            return StyleEnd::Collected;
        };
        if length < from {
            return StyleEnd::BeforeItsStart;
        }
        self.spans.push(from..length);
        StyleEnd::Collected
    }

    pub fn give_back_its_buffer(&mut self) {
        self.spans = Vec::new();
    }

    pub const fn bytes_held(&self) -> usize {
        self.spans
            .capacity()
            .saturating_mul(size_of::<Range<usize>>())
    }

    pub const fn bytes_a_place_holds(&self) -> usize {
        self.spans.len().saturating_mul(size_of::<Range<usize>>())
    }

    pub fn spans(&self) -> &[Range<usize>] {
        &self.spans
    }
}

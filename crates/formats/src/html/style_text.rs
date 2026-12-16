use std::ops::Range;

const STYLE_END_TAG_LENGTH: usize = b"</style>".len();

#[derive(Default)]
pub struct StyleText {
    from: Option<StyleFrom>,
    spans: Vec<Range<usize>>,
    chunk: ChunkPlace,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StyleFrom {
    At(usize),
    AfterTheNextChunksWhitespace,
}

#[derive(Debug, Clone, Copy, Default)]
struct ChunkPlace {
    at: usize,
    length: usize,
    leading_whitespace: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StyleEnd {
    Collected,
    BeforeItsStart,
}

impl StyleText {
    pub fn start_a_chunk(&mut self, in_a_style: bool, length: usize, leading_whitespace: usize) {
        self.spans.clear();
        self.chunk = ChunkPlace {
            at: leading_whitespace,
            length,
            leading_whitespace,
        };
        if in_a_style {
            self.from = Some(match self.from {
                Some(StyleFrom::AfterTheNextChunksWhitespace) => StyleFrom::At(leading_whitespace),
                Some(StyleFrom::At(_)) | None => StyleFrom::At(0),
            });
        }
    }

    pub const fn passed(&mut self, bytes: usize) {
        self.chunk.at = self.chunk.at.saturating_add(bytes);
    }

    pub const fn at(&self) -> usize {
        self.chunk.at
    }

    pub const fn begin_at(&mut self, at: usize) {
        self.from = Some(if at >= self.chunk.length {
            StyleFrom::AfterTheNextChunksWhitespace
        } else {
            StyleFrom::At(at)
        });
    }

    pub const fn drop_since_the_last_append(&mut self) {
        self.from = None;
    }

    pub fn end_at_the_end_tag(&mut self) -> StyleEnd {
        let from = match self.from.take() {
            Some(StyleFrom::At(from)) => from,
            Some(StyleFrom::AfterTheNextChunksWhitespace) => self.chunk.leading_whitespace,
            None => return StyleEnd::Collected,
        };
        match self.chunk.at.checked_sub(STYLE_END_TAG_LENGTH) {
            Some(end) if end >= from => {
                self.spans.push(from..end);
                StyleEnd::Collected
            }
            Some(_) | None => StyleEnd::BeforeItsStart,
        }
    }

    pub fn end_a_chunk(&mut self) {
        if let Some(StyleFrom::At(from)) = self.from {
            self.spans.push(from..self.chunk.length);
        }
    }

    pub fn spans(&self) -> &[Range<usize>] {
        &self.spans
    }
}

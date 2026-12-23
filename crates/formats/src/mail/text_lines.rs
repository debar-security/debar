use debar_platform::input::InputError;

use crate::mail::headers::TransferEncoding;
use crate::mail::line_decoding::{
    Base64Carry, as_written, base64, base64_flush, is_yenc_end, quoted_printable, yenc,
};
use crate::mail::lines::{Reading, up_to_the_first_nul};
use crate::mail::output::{Decoding, TextSegment, YencStart};
use crate::mail::stored::{Mark, Span, StoredLines};
use crate::object::Object;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TextRule {
    Copied,
    Decoded(Decoding),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct TextSource {
    lines: Span,
    rule: TextRule,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TextPosition {
    pub index: u64,
    source: usize,
    within: Within,
}

impl TextPosition {
    pub const fn stored_at(self) -> Option<u64> {
        match self.within {
            Within::Line { mark, .. } => Some(mark.position),
            Within::Flush { .. } => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Within {
    Line { mark: Mark, carry: Base64Carry },
    Flush { carry: Base64Carry },
}

struct ReadLine {
    within: Within,
    text: Option<Vec<u8>>,
}

pub struct TextLine {
    pub position: TextPosition,
    pub text: Option<Vec<u8>>,
}

pub struct TextLines<'o> {
    object: Object<'o>,
    reading: Reading,
    sources: Vec<TextSource>,
    next_source: usize,
    next_index: u64,
    current: Option<Running<'o>>,
    until: Option<TextPosition>,
}

struct Running<'o> {
    source: usize,
    rule: TextRule,
    lines: StoredLines<'o>,
    carry: Base64Carry,
    stage: Stage,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stage {
    Reading,
    Flushing,
    Finished,
}

impl<'o> TextLines<'o> {
    pub fn new(object: &Object<'o>, segments: &[TextSegment], reading: Reading) -> Self {
        let mut sources = Vec::new();
        for segment in segments {
            sources_of(segment, &mut sources);
        }
        Self {
            object: object.clone(),
            reading,
            sources,
            next_source: 0,
            next_index: 0,
            current: None,
            until: None,
        }
    }

    fn span_read_in(&self, source: usize, lines: Span) -> Span {
        let Some(TextPosition {
            source: last_source,
            within: Within::Line { mark, .. },
            ..
        }) = self.until
        else {
            return lines;
        };
        if last_source != source {
            return lines;
        }
        Span {
            to: lines.to.min(mark.position),
            ..lines
        }
    }

    pub fn resumed_at(
        object: &Object<'o>,
        segments: &[TextSegment],
        position: TextPosition,
        until: Option<TextPosition>,
        reading: Reading,
    ) -> Self {
        let mut lines = Self::new(object, segments, reading);
        lines.until = until;
        let Some(source) = lines.sources.get(position.source).copied() else {
            lines.next_source = lines.sources.len();
            return lines;
        };
        let (from, carry, stage) = match position.within {
            Within::Line { mark, carry } => (mark, carry, Stage::Reading),
            Within::Flush { carry } => (
                Mark {
                    position: source.lines.to,
                    storing: source.lines.from.storing,
                },
                carry,
                Stage::Flushing,
            ),
        };
        lines.current = Some(Running {
            source: position.source,
            rule: source.rule,
            lines: StoredLines::new(
                object,
                lines.span_read_in(
                    position.source,
                    Span {
                        from,
                        to: source.lines.to,
                    },
                ),
                reading,
            ),
            carry,
            stage,
        });
        lines.next_source = position.source.saturating_add(1);
        lines.next_index = position.index;
        lines
    }

    pub const fn lines_read(&self) -> u64 {
        self.next_index
    }

    pub fn next_line(&mut self) -> Result<Option<TextLine>, InputError> {
        loop {
            let Some(running) = &mut self.current else {
                let Some(source) = self.sources.get(self.next_source).copied() else {
                    return Ok(None);
                };
                self.current = Some(Running {
                    source: self.next_source,
                    rule: source.rule,
                    lines: StoredLines::new(
                        &self.object,
                        self.span_read_in(self.next_source, source.lines),
                        self.reading,
                    ),
                    carry: Base64Carry::default(),
                    stage: Stage::Reading,
                });
                self.next_source = self.next_source.saturating_add(1);
                continue;
            };
            let Some(ReadLine { within, text }) = running.next_line()? else {
                self.current = None;
                continue;
            };
            let position = TextPosition {
                index: self.next_index,
                source: running.source,
                within,
            };
            self.next_index = self.next_index.saturating_add(1);
            return Ok(Some(TextLine { position, text }));
        }
    }
}

impl Running<'_> {
    fn next_line(&mut self) -> Result<Option<ReadLine>, InputError> {
        loop {
            match self.stage {
                Stage::Reading => {}
                Stage::Flushing => {
                    self.stage = Stage::Finished;
                    return Ok(self.flushed());
                }
                Stage::Finished => return Ok(None),
            }
            let carry = self.carry;
            let Some(line) = self.lines.next_line()? else {
                self.stage = Stage::Flushing;
                continue;
            };
            let within = Within::Line {
                mark: line.mark,
                carry,
            };
            let original = line.text.as_deref();
            match self.rule {
                TextRule::Copied => {
                    return Ok(Some(ReadLine {
                        within,
                        text: line.text,
                    }));
                }
                TextRule::Decoded(decoding) => {
                    if decoding == Decoding::Base64 && original.is_none() {
                        continue;
                    }
                    let text = decoded_line(decoding, original, &mut self.carry);
                    if decoding == Decoding::Base64
                        && original.is_some_and(|original| original.contains(&b'='))
                    {
                        self.stage = Stage::Flushing;
                    }
                    return Ok(Some(ReadLine { within, text }));
                }
            }
        }
    }

    fn flushed(&mut self) -> Option<ReadLine> {
        if self.rule != TextRule::Decoded(Decoding::Base64) {
            return None;
        }
        let carry = self.carry;
        let mut flushed = Vec::new();
        base64_flush(&mut self.carry, &mut flushed);
        let flushed = up_to_the_first_nul(&flushed);
        if flushed.is_empty() {
            return None;
        }
        Some(ReadLine {
            within: Within::Flush { carry },
            text: Some(flushed.to_vec()),
        })
    }
}

fn decoded_line(
    decoding: Decoding,
    original: Option<&[u8]>,
    carry: &mut Base64Carry,
) -> Option<Vec<u8>> {
    let mut decoded = Vec::new();
    match decoding {
        Decoding::AsWritten => as_written(original, &mut decoded),
        Decoding::QuotedPrintable => quoted_printable(original, &mut decoded),
        Decoding::Base64 => base64(original, carry, &mut decoded),
        Decoding::YEnc => {
            if !is_yenc_end(original) {
                yenc(original, &mut decoded);
            }
        }
    }
    let decoded = up_to_the_first_nul(&decoded);
    match (decoded.first(), original) {
        (None | Some(b'\n'), _) => None,
        (_, Some(original)) if decoded.starts_with(original) => Some(original.to_vec()),
        _ => Some(decoded.to_vec()),
    }
}

fn sources_of(segment: &TextSegment, sources: &mut Vec<TextSource>) {
    match segment {
        TextSegment::AsWritten { lines } => sources.push(TextSource {
            lines: *lines,
            rule: TextRule::Copied,
        }),
        TextSegment::Decoded {
            lines,
            encodings,
            yenc_from,
        } => {
            if encodings.contains(&TransferEncoding::Uuencode) {
                return;
            }
            if encodings.contains(&TransferEncoding::Yencode) && yenc_from.is_none() {
                return;
            }
            for encoding in encodings {
                let rule = match encoding {
                    TransferEncoding::AsWritten
                    | TransferEncoding::Binary
                    | TransferEncoding::EightBit => TextRule::Copied,
                    TransferEncoding::QuotedPrintable => {
                        TextRule::Decoded(Decoding::QuotedPrintable)
                    }
                    TransferEncoding::Base64 => TextRule::Decoded(Decoding::Base64),
                    TransferEncoding::Binhex | TransferEncoding::Uuencode => {
                        TextRule::Decoded(Decoding::AsWritten)
                    }
                    TransferEncoding::Yencode => TextRule::Decoded(Decoding::YEnc),
                };
                let from = match (encoding, yenc_from) {
                    (TransferEncoding::Yencode, Some(YencStart::At(from))) => *from,
                    (TransferEncoding::Yencode, _) => continue,
                    _ => lines.from,
                };
                sources.push(TextSource {
                    lines: Span { from, to: lines.to },
                    rule,
                });
            }
        }
    }
}

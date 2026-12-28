use std::fmt;
use std::rc::Rc;

use debar_platform::input::{InputError, ObjectBytes};

use crate::byte_store::{Production, write_within};
use crate::encoded_lines::line_decoding::{
    Base64Carry, Decoding, as_written, base64, base64_flush, is_yenc_end, quoted_printable, yenc,
};
use crate::encoded_lines::lines::{LineReader, Reading, charge_work_on};
use crate::encoded_lines::uuencoded_block::next_uudecoded_line;
use crate::held_bytes::{BoundedMemory, ChargedRoom};
use crate::lines_read::{Decoded, LinesRead, ReadBecause};
use crate::mail::headers::TransferEncoding;
use crate::mail::stored::{LinesGiven, Mark, Span, StoredLines, UuencodedBlocks};
use crate::mail::text_lines::{TextLines, TextPosition};
use crate::module::ModuleError;
use crate::object::Object;

pub const BOUNCE_HEADER: &[u8] = b"Received: by clamd (bounce)\n";
const BYTES_OF_THE_BOUNCE_HEADER_THAT_ARE_NO_BLANKS: u8 = 24;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum YencStart {
    AfterTheLastLine,
    At(Mark),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Planned {
    Output(Output),
    TextReadAsAPage(Output),
    UuencodedBlocks(UuencodedBlocks),
}

impl From<Output> for Planned {
    fn from(output: Output) -> Self {
        Self::Output(output)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TextSegment {
    AsWritten {
        lines: Span,
    },
    Decoded {
        lines: Span,
        encodings: Vec<TransferEncoding>,
        yenc_from: Option<YencStart>,
    },
}

#[derive(Clone)]
pub struct HeldText(Rc<KeptText>);

struct KeptText {
    segments: Vec<TextSegment>,
    _charged: ChargedRoom,
}

impl HeldText {
    pub fn fits(memory: &BoundedMemory, segments: &[TextSegment]) -> bool {
        memory.room_for(bytes_held_by(segments)).is_some()
    }

    pub fn within(memory: &BoundedMemory, mut segments: Vec<TextSegment>) -> Option<Self> {
        segments.shrink_to_fit();
        let bytes = bytes_held_by(&segments);
        memory.room_for(bytes).map(|charged| {
            Self(Rc::new(KeptText {
                segments,
                _charged: charged,
            }))
        })
    }

    pub fn segments(&self) -> &[TextSegment] {
        &self.0.segments
    }
}

impl PartialEq for HeldText {
    fn eq(&self, other: &Self) -> bool {
        self.segments() == other.segments()
    }
}

impl Eq for HeldText {}

impl fmt::Debug for HeldText {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.segments().fmt(formatter)
    }
}

fn bytes_held_by(segments: &[TextSegment]) -> u64 {
    let encodings = segments
        .iter()
        .map(|segment| match segment {
            TextSegment::AsWritten { .. } => 0,
            TextSegment::Decoded { encodings, .. } => encodings
                .capacity()
                .saturating_mul(size_of::<TransferEncoding>()),
        })
        .fold(0usize, usize::saturating_add);
    let list = segments.len().saturating_mul(size_of::<TextSegment>());
    u64::try_from(
        size_of::<KeptText>()
            .saturating_add(RC_COUNTS_BYTES)
            .saturating_add(list)
            .saturating_add(encodings),
    )
    .unwrap_or(u64::MAX)
}

const WORK_OF_PRODUCING_A_PART_IN_BYTES: usize = 4096;
const RC_COUNTS_BYTES: usize = 2 * size_of::<usize>();

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Output {
    Lines {
        lines: Span,
        decoding: Decoding,
    },
    Bounce {
        lines: Span,
    },
    TypedBounce {
        text: HeldText,
        from: TextPosition,
        until: Option<TextPosition>,
        lines: u64,
    },
    TextPart {
        segments: HeldText,
    },
    Uudecoded {
        from: u64,
    },
}

impl Output {
    pub fn lines_read(&self) -> Option<LinesRead> {
        let (from, to, decoded, put_before) = match self {
            Self::Lines { lines, decoding } => (
                lines.from.position,
                lines.to,
                match decoding {
                    Decoding::AsWritten => Decoded::AsWritten,
                    Decoding::QuotedPrintable => Decoded::QuotedPrintable,
                    Decoding::Base64 => Decoded::Base64,
                    Decoding::YEnc => Decoded::YEnc,
                },
                0,
            ),
            Self::Bounce { lines } => (
                lines.from.position,
                lines.to,
                Decoded::AsWritten,
                BYTES_OF_THE_BOUNCE_HEADER_THAT_ARE_NO_BLANKS,
            ),
            Self::Uudecoded { from } => (*from, *from, Decoded::Uuencoded, 0),
            Self::TypedBounce { .. } | Self::TextPart { .. } => return None,
        };
        Some(LinesRead {
            from,
            to,
            decoded,
            put_before,
            because: ReadBecause::ItMayBeReadSoToo,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Written {
    pub length: u64,
    pub given: LinesGiven,
}

pub fn produce(
    object: &Object<'_>,
    output: &Output,
    production: &mut dyn Production,
    most_written: u64,
) -> Result<Written, ModuleError> {
    charge_work_on(object, WORK_OF_PRODUCING_A_PART_IN_BYTES)?;
    let mut stream = OutputStream::new(object, output.clone(), Reading::Again);
    let mut length = 0u64;
    let mut piece = Vec::new();
    while stream.next_piece(&mut piece)? {
        length = length.saturating_add(piece.as_slice().length());
        write_within(production, &piece, most_written)?;
        piece.clear();
    }
    Ok(Written {
        length,
        given: stream.given,
    })
}

pub fn produced_whole(
    object: &Object<'_>,
    output: Output,
    most_bytes: usize,
) -> Result<Option<Vec<u8>>, InputError> {
    let mut stream = OutputStream::new(object, output, Reading::Again);
    let mut text = Vec::new();
    while stream.next_piece(&mut text)? {
        if text.len() > most_bytes {
            return Ok(None);
        }
    }
    Ok(Some(text))
}

struct OutputStream<'o> {
    object: Object<'o>,
    reading: Reading,
    pending: Vec<Source>,
    current: Option<Running<'o>>,
    given: LinesGiven,
}

enum Source {
    Fixed(&'static [u8]),
    Lines(Span, Decoding),
    Text {
        segments: HeldText,
        from: Option<TextPosition>,
        until: Option<TextPosition>,
        lines: Option<u64>,
    },
    Uudecoded(u64),
}

enum Running<'o> {
    Lines {
        lines: StoredLines<'o>,
        decoding: Decoding,
        carry: Base64Carry,
        finished: bool,
    },
    Text {
        lines: Box<TextLines<'o>>,
        left: Option<u64>,
    },
    Uudecoded {
        reader: LineReader<'o>,
        finished: bool,
    },
}

impl<'o> OutputStream<'o> {
    fn new(object: &Object<'o>, output: Output, reading: Reading) -> Self {
        let mut pending = Vec::new();
        match output {
            Output::Lines { lines, decoding } => {
                pending.push(Source::Lines(lines, decoding));
            }
            Output::Bounce { lines } => {
                pending.push(Source::Fixed(BOUNCE_HEADER));
                pending.push(Source::Lines(lines, Decoding::AsWritten));
            }
            Output::TypedBounce {
                text,
                from,
                until,
                lines,
            } => {
                pending.push(Source::Fixed(BOUNCE_HEADER));
                pending.push(Source::Text {
                    segments: text,
                    from: Some(from),
                    until,
                    lines: Some(lines),
                });
            }
            Output::TextPart { segments } => pending.push(Source::Text {
                segments,
                from: None,
                until: None,
                lines: None,
            }),
            Output::Uudecoded { from } => pending.push(Source::Uudecoded(from)),
        }
        pending.reverse();
        Self {
            object: object.clone(),
            reading,
            pending,
            current: None,
            given: LinesGiven::NotEveryLine,
        }
    }

    fn next_piece(&mut self, piece: &mut Vec<u8>) -> Result<bool, InputError> {
        loop {
            if let Some(running) = &mut self.current {
                if running.next_piece(piece)? {
                    return Ok(true);
                }
                self.given = running.lines_given();
                self.current = None;
            }
            let Some(source) = self.pending.pop() else {
                return Ok(false);
            };
            match source {
                Source::Fixed(bytes) => {
                    piece.extend_from_slice(bytes);
                    return Ok(true);
                }
                Source::Lines(span, decoding) => {
                    self.current = Some(Running::Lines {
                        lines: StoredLines::new(&self.object, span, self.reading)
                            .decoded_as(decoding),
                        decoding,
                        carry: Base64Carry::default(),
                        finished: false,
                    });
                }
                Source::Text {
                    segments,
                    from,
                    until,
                    lines,
                } => {
                    let text = match from {
                        Some(from) => TextLines::resumed_at(
                            &self.object,
                            segments.segments(),
                            from,
                            until,
                            self.reading,
                        ),
                        None => TextLines::new(&self.object, segments.segments(), self.reading),
                    };
                    self.current = Some(Running::Text {
                        lines: Box::new(text),
                        left: lines,
                    });
                }
                Source::Uudecoded(from) => {
                    let reader =
                        LineReader::new(&self.object, from, self.object.length(), self.reading);
                    self.current = Some(Running::Uudecoded {
                        reader,
                        finished: false,
                    });
                }
            }
        }
    }
}

impl Running<'_> {
    const fn lines_given(&self) -> LinesGiven {
        match self {
            Running::Lines { lines, .. } => lines.lines_given(),
            Running::Text { .. } => LinesGiven::NotEveryLine,
            Running::Uudecoded { reader, .. } => LinesGiven::EveryLine {
                up_to: reader.position(),
            },
        }
    }

    fn next_piece(&mut self, piece: &mut Vec<u8>) -> Result<bool, InputError> {
        match self {
            Running::Lines {
                lines,
                decoding,
                carry,
                finished,
            } => loop {
                if *finished {
                    return Ok(false);
                }
                let Some(line) = lines.next_line()? else {
                    *finished = true;
                    finish(*decoding, carry, piece);
                    return Ok(!piece.is_empty());
                };
                if line_piece(*decoding, line.text.as_deref(), carry, piece) == Flow::Stop {
                    *finished = true;
                    finish(*decoding, carry, piece);
                    return Ok(!piece.is_empty());
                }
                if !piece.is_empty() {
                    return Ok(true);
                }
            },
            Running::Text { lines, left } => {
                if *left == Some(0) {
                    return Ok(false);
                }
                let Some(line) = lines.next_line()? else {
                    return Ok(false);
                };
                *left = left.map(|left| left.saturating_sub(1));
                if let Some(text) = line.text {
                    piece.extend_from_slice(&text);
                }
                piece.push(b'\n');
                Ok(true)
            }
            Running::Uudecoded { reader, finished } => {
                if *finished {
                    return Ok(false);
                }
                if !next_uudecoded_line(reader, piece)? {
                    *finished = true;
                    return Ok(false);
                }
                Ok(true)
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Flow {
    Going,
    Stop,
}

fn line_piece(
    decoding: Decoding,
    line: Option<&[u8]>,
    carry: &mut Base64Carry,
    piece: &mut Vec<u8>,
) -> Flow {
    match decoding {
        Decoding::AsWritten => as_written(line, piece),
        Decoding::QuotedPrintable => quoted_printable(line, piece),
        Decoding::Base64 => base64(line, carry, piece),
        Decoding::YEnc => {
            if line.is_none() {
                return Flow::Going;
            }
            if is_yenc_end(line) {
                return Flow::Stop;
            }
            yenc(line, piece);
        }
    }
    Flow::Going
}

fn finish(decoding: Decoding, carry: &mut Base64Carry, piece: &mut Vec<u8>) {
    if decoding == Decoding::Base64 {
        base64_flush(carry, piece);
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use crate::byte_store::ProducedInMemory;

    const ROOM: u64 = 1000;
    const UUENCODED_45_BYTES: &[u8] =
        b"M86%A86%A86%A86%A86%A86%A86%A86%A86%A86%A86%A86%A86%A86%A86%A\n";
    const LINES: usize = 100;

    #[test]
    fn the_places_in_a_bounce_are_counted_after_its_header() {
        let bytes = BOUNCE_HEADER
            .iter()
            .filter(|byte| !byte.is_ascii_whitespace())
            .count();
        assert_eq!(
            usize::from(BYTES_OF_THE_BOUNCE_HEADER_THAT_ARE_NO_BLANKS),
            bytes
        );
    }

    #[test]
    fn a_part_past_the_room_is_measured_whole_and_written_only_up_to_it() {
        let object = Object::held(
            UUENCODED_45_BYTES.repeat(LINES),
            debar_matching::WorkMeter::unlimited(),
        );
        let mut production = ProducedInMemory::default();

        let written = produce(
            &object,
            &Output::Uudecoded { from: 0 },
            &mut production,
            ROOM,
        )
        .unwrap();

        assert_eq!(written.length, u64::try_from(45 * LINES).unwrap());
        assert_eq!(production.length(), ROOM);
    }
}

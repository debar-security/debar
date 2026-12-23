use crate::mail::content_left::Decoded;
use crate::mail::generous_headers::Encodings;
use crate::mail::header_text::starts_with_ignoring_case;
use crate::mail::line_decoding::{lacks_blanks_at_its_end, uudecoded_line};
use crate::mail::lines::RawLine;
use crate::mail::marker_lines::names_binhex;

const BINHEX_DATA: &[u8] = b":";
const YENC_BEGIN: &[u8] = b"=ybegin ";
const YENC_PART: &[u8] = b"=ypart ";
const YENC_END: &[u8] = b"=yend";
const YENC_ESCAPE: u8 = b'=';
const UUENCODE_BEGIN: &[u8] = b"begin";
const UUENCODE_END: &[u8] = b"end";
const BASE64_BEGIN: &[u8] = b"begin-base64 ";
const BASE64_END: &[u8] = b"====";
const ENCRYPTED_TEXT: &[u8] = b"-----BEGIN PGP MESSAGE-----";
const MARKS_OF_A_QUOTED_LINE: &[u8] = b"> |:\t";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EncodedBlock {
    pub from: u64,
    pub to: u64,
    pub decoded: Decoded,
    pub has_another_reading: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockEnded {
    Nothing,
    BinhexFile,
    EncryptedText,
    UuencodedTextNotDecoded,
    Damaged,
    Block { block: EncodedBlock, damaged: bool },
}

#[derive(Debug, Default)]
pub struct BlockSearch {
    within: Within,
    after_a_binhex_notice: bool,
    after_uuencoded_data_not_read: bool,
    has_another_reading: bool,
}

#[derive(Debug, Default, Clone, Copy)]
enum Within {
    #[default]
    Nothing,
    Uuencoded {
        from: u64,
        decoded_a_line: bool,
        damaged: bool,
    },
    Base64 {
        from: u64,
    },
    YencHeader,
    Yenc {
        from: u64,
    },
    AfterAUuencodedStartNotDecoded {
        marks: usize,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UuencodedLine {
    Decodes,
    EndsTheBlock,
    Damaged,
}

impl BlockSearch {
    pub fn next(
        &mut self,
        line: &RawLine,
        after: u64,
        encodings: Encodings,
        is_a_binhex_notice: bool,
    ) -> BlockEnded {
        let text = line.text.as_slice();
        if self.after_a_binhex_notice && text.starts_with(BINHEX_DATA) {
            self.after_a_binhex_notice = false;
            return BlockEnded::BinhexFile;
        }
        if text.trim_ascii_end() == ENCRYPTED_TEXT {
            return BlockEnded::EncryptedText;
        }
        self.after_a_binhex_notice |= is_a_binhex_notice;
        let (ended, line_is_taken) = self.within_the_block(line);
        if line_is_taken {
            self.has_another_reading |= may_be_read_another_way(line)
                || (matches!(self.within, Within::Yenc { .. }) && text.contains(&YENC_ESCAPE))
                || (matches!(self.within, Within::Uuencoded { .. })
                    && lacks_blanks_at_its_end(text));
            return ended;
        }
        self.within = start_of_a_block(text, after, encodings);
        self.has_another_reading = false;
        if self.after_uuencoded_data_not_read
            && matches!(self.within, Within::Nothing)
            && ended == BlockEnded::Nothing
            && may_be_uuencoded(text)
        {
            self.after_uuencoded_data_not_read = false;
            if uuencoded(text) != UuencodedLine::Decodes {
                return BlockEnded::Damaged;
            }
            self.within = Within::Uuencoded {
                from: line.start,
                decoded_a_line: true,
                damaged: true,
            };
            self.has_another_reading =
                may_be_read_another_way(line) || lacks_blanks_at_its_end(text);
        }
        ended
    }

    pub const fn a_blank_line_changes_nothing(&self) -> bool {
        matches!(self.within, Within::Nothing)
    }

    pub const fn goes_on(&mut self) {
        self.has_another_reading = true;
    }

    pub fn end(&mut self, at: u64) -> BlockEnded {
        self.after_a_binhex_notice = false;
        self.after_uuencoded_data_not_read = false;
        let never_closed = matches!(self.within, Within::Base64 { .. } | Within::Yenc { .. });
        self.ended(at, never_closed)
    }

    fn within_the_block(&mut self, line: &RawLine) -> (BlockEnded, bool) {
        let text = line.text.as_slice();
        match self.within {
            Within::Nothing => (BlockEnded::Nothing, false),
            Within::Uuencoded {
                from,
                decoded_a_line,
                damaged,
            } => match uuencoded(text) {
                UuencodedLine::Decodes => {
                    self.within = Within::Uuencoded {
                        from,
                        decoded_a_line: true,
                        damaged,
                    };
                    (BlockEnded::Nothing, true)
                }
                UuencodedLine::EndsTheBlock => {
                    self.after_uuencoded_data_not_read = !text.eq_ignore_ascii_case(UUENCODE_END);
                    (self.ended(line.start, false), true)
                }
                UuencodedLine::Damaged if decoded_a_line => (self.ended(line.start, true), false),
                UuencodedLine::Damaged if may_be_uuencoded(text) => {
                    self.within = Within::Uuencoded {
                        from,
                        decoded_a_line,
                        damaged: true,
                    };
                    (BlockEnded::Damaged, true)
                }
                UuencodedLine::Damaged if damaged => {
                    self.after_uuencoded_data_not_read = true;
                    self.within = Within::Nothing;
                    (BlockEnded::Nothing, false)
                }
                UuencodedLine::Damaged => {
                    self.within = Within::Uuencoded {
                        from,
                        decoded_a_line,
                        damaged: true,
                    };
                    (BlockEnded::Nothing, true)
                }
            },
            Within::Base64 { .. } => {
                if text.starts_with(BASE64_END) {
                    (self.ended(line.start, false), true)
                } else if text.iter().all(|byte| may_be_in_base64(*byte))
                    && !text.starts_with(YENC_BEGIN)
                    && !starts_another_kind_of_block(text)
                {
                    (BlockEnded::Nothing, true)
                } else {
                    (self.ended(line.start, true), false)
                }
            }
            Within::YencHeader | Within::Yenc { .. } if starts_another_kind_of_block(text) => {
                (self.ended(line.start, true), false)
            }
            Within::YencHeader | Within::Yenc { .. } if text.starts_with(YENC_END) => {
                (self.ended(line.start, false), true)
            }
            Within::YencHeader | Within::Yenc { .. } if text.starts_with(YENC_BEGIN) => {
                (self.ended(line.start, true), false)
            }
            Within::YencHeader => {
                if !text.starts_with(YENC_PART) {
                    self.within = Within::Yenc { from: line.start };
                }
                (BlockEnded::Nothing, true)
            }
            Within::Yenc { .. } => (BlockEnded::Nothing, true),
            Within::AfterAUuencodedStartNotDecoded { marks } => {
                self.within = Within::Nothing;
                let data = text.get(marks..).unwrap_or_default();
                if uuencoded(data) == UuencodedLine::Decodes {
                    (BlockEnded::UuencodedTextNotDecoded, true)
                } else {
                    (BlockEnded::Nothing, false)
                }
            }
        }
    }

    fn ended(&mut self, to: u64, damaged: bool) -> BlockEnded {
        let has_another_reading = std::mem::take(&mut self.has_another_reading);
        let block = |from, decoded| EncodedBlock {
            from,
            to,
            decoded,
            has_another_reading,
        };
        match std::mem::take(&mut self.within) {
            Within::Uuencoded {
                from,
                decoded_a_line: true,
                damaged: damaged_before,
            } => BlockEnded::Block {
                block: block(from, Decoded::Uuencoded),
                damaged: damaged || damaged_before,
            },
            Within::Base64 { from } => BlockEnded::Block {
                block: block(from, Decoded::Base64),
                damaged,
            },
            Within::Yenc { from } => BlockEnded::Block {
                block: block(from, Decoded::YEnc),
                damaged,
            },
            Within::Nothing
            | Within::Uuencoded { .. }
            | Within::YencHeader
            | Within::AfterAUuencodedStartNotDecoded { .. } => {
                if damaged {
                    BlockEnded::Damaged
                } else {
                    BlockEnded::Nothing
                }
            }
        }
    }
}

pub fn may_announce_a_block(text: &[u8]) -> bool {
    starts_a_block(text) || text.trim_ascii_end() == ENCRYPTED_TEXT || names_binhex(text)
}

pub fn starts_a_block(text: &[u8]) -> bool {
    let as_written = Encodings {
        as_written: true,
        ..Encodings::default()
    };
    !matches!(start_of_a_block(text, 0, as_written), Within::Nothing)
}

fn start_of_a_block(text: &[u8], after: u64, encodings: Encodings) -> Within {
    if text.starts_with(YENC_BEGIN) {
        return Within::YencHeader;
    }
    if encodings.quoted_printable && !encodings.as_written {
        return Within::Nothing;
    }
    if starts_with_ignoring_case(text, BASE64_BEGIN) {
        return Within::Base64 { from: after };
    }
    let marks = text
        .iter()
        .position(|byte| !MARKS_OF_A_QUOTED_LINE.contains(byte))
        .unwrap_or(text.len());
    let unmarked = text.get(marks..).unwrap_or_default();
    if !starts_uuencoded_text(unmarked) {
        return Within::Nothing;
    }
    if marks > 0 {
        return Within::AfterAUuencodedStartNotDecoded { marks };
    }
    Within::Uuencoded {
        from: after,
        decoded_a_line: false,
        damaged: false,
    }
}

fn may_be_read_another_way(line: &RawLine) -> bool {
    line.cut || line.is_not_kept_as_written() || line.ended_by == b"\n\r"
}

fn starts_another_kind_of_block(text: &[u8]) -> bool {
    starts_with_ignoring_case(text, BASE64_BEGIN) || starts_uuencoded_text(text)
}

const fn may_be_in_base64(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'=' | b' ' | b'\t')
}

fn may_be_uuencoded(text: &[u8]) -> bool {
    let Some((count, data)) = text.split_first() else {
        return false;
    };
    let bytes = usize::from(count.wrapping_sub(b' ') & 0x3f);
    let characters = bytes.div_ceil(3).saturating_mul(4).min(data.len());
    let data = data.get(..characters).unwrap_or_default();
    bytes > 0
        && (b' '..=b'`').contains(count)
        && !data.is_empty()
        && data.iter().all(|byte| (b' '..=b'`').contains(byte))
}

fn starts_uuencoded_text(text: &[u8]) -> bool {
    if !starts_with_ignoring_case(text, UUENCODE_BEGIN) {
        return false;
    }
    let after = text.get(UUENCODE_BEGIN.len()..).unwrap_or_default();
    let mode = after.trim_ascii_start();
    let digits = mode.iter().take_while(|byte| byte.is_ascii_digit()).count();
    mode.len() < after.len() && digits > 0 && mode.get(digits).is_none_or(u8::is_ascii_whitespace)
}

fn uuencoded(line: &[u8]) -> UuencodedLine {
    let ends = line.is_empty()
        || line.eq_ignore_ascii_case(UUENCODE_END)
        || line.first().is_some_and(|count| count & 0x3f == b' ');
    if ends {
        return UuencodedLine::EndsTheBlock;
    }
    if !starts_uuencoded_text(line) && uudecoded_line(line, &mut Vec::new()) {
        UuencodedLine::Decodes
    } else {
        UuencodedLine::Damaged
    }
}

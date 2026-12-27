use crate::encoded_lines::base64_groups::Base64Groups;
use crate::encoded_lines::base64_padding::Base64Padding;
use crate::encoded_lines::line_decoding::{lacks_blanks_at_its_end, uudecoded_line};
use crate::encoded_lines::lines::RawLine;
use crate::lines_read::Decoded;
use crate::text_search::{contains, starts_with_ignoring_case};

const LETTERS_THAT_SHOW_UUENCODED_DATA: usize = 16;
const BINHEX_DATA: &[u8] = b":";
const YENC_BEGIN: &[u8] = b"=ybegin ";
const YENC_PART: &[u8] = b"=ypart ";
const YENC_END: &[u8] = b"=yend";
const YENC_ESCAPE: u8 = b'=';
const UUENCODE_BEGIN: &[u8] = b"begin";
const UUENCODE_END: &[u8] = b"end";
const BASE64_BEGIN: &[u8] = b"begin-base64";
const ENCODED_NAME: &[u8] = b"-encoded";
const BASE64_END: &[u8] = b"====";
const MARK_AROUND_A_PGP_LINE: &[u8] = b"-----";
const WHOLE_PGP_MESSAGE: &[u8] = b"-----BEGIN PGP MESSAGE-----";
const PART_OF_A_PGP_MESSAGE: &[u8] = b"-----BEGIN PGP MESSAGE, PART ";
const BYTE_ORDER_MARK: &[u8] = b"\xef\xbb\xbf";
const MARKS_OF_A_QUOTED_LINE: &[u8] = b"> |:\t";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EncodedBlock {
    pub announced_at: u64,
    pub from: u64,
    pub to: u64,
    pub decoded: Decoded,
    pub has_another_reading: bool,
    pub goes_on_after_padding: bool,
    pub goes_on_within_a_group: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockEnded {
    BinhexFile { starts_at: u64 },
    EncryptedText,
    QuotedTextNotDecoded,
    Damaged { announced_at: u64 },
    Block { block: EncodedBlock, damaged: bool },
}

#[derive(Debug, Default)]
pub struct BlockSearch {
    uuencoded: UuencodedSearch,
    base64: Option<Base64Block>,
    yenc: Option<YencBlock>,
    quoted: Option<Start>,
    after_a_binhex_notice: bool,
    a_block_took_the_line: bool,
    ended: Vec<BlockEnded>,
}

#[derive(Debug, Default)]
struct UuencodedSearch {
    open: Option<UuencodedBlock>,
    after_a_line_of_no_data: bool,
}

#[derive(Debug, Clone, Copy)]
struct UuencodedBlock {
    announced_at: u64,
    from: u64,
    decoded_a_line: bool,
    damaged: bool,
    has_another_reading: bool,
}

#[derive(Debug, Clone, Copy)]
struct Base64Block {
    announced_at: u64,
    from: u64,
    padding: Base64Padding,
    groups: Base64Groups,
}

#[derive(Debug, Clone, Copy, Default)]
struct YencBlock {
    announced_at: u64,
    from: Option<u64>,
    has_another_reading: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Start {
    kind: Kind,
    marks: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Uuencoded,
    Base64,
    YEnc,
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
        only_once_decoded: bool,
        is_a_binhex_notice: bool,
    ) {
        let text = line.text.as_slice();
        if self.after_a_binhex_notice && starts_binhex_data(text) {
            self.after_a_binhex_notice = false;
            self.ended.push(BlockEnded::BinhexFile {
                starts_at: line.start,
            });
        }
        self.after_a_binhex_notice |= is_a_binhex_notice;
        if starts_encrypted_text(text) {
            self.ended.push(BlockEnded::EncryptedText);
        }
        if let Some(quoted) = self.quoted.take()
            && holds_data_of(quoted, text)
        {
            self.ended.push(BlockEnded::QuotedTextNotDecoded);
        }
        let start = start_of_a_block(text);
        let of_uuencoding = self.uuencoded.next(line, start, &mut self.ended);
        let of_base64 = self.next_of_base64(line, start);
        let of_yenc = self.next_of_yenc(line);
        self.a_block_took_the_line = of_uuencoding || of_base64 || of_yenc;
        let Some(start) = start else {
            return;
        };
        if start.marks > 0 {
            self.quoted = Some(start);
        } else if start.kind == Kind::YEnc {
            self.yenc = Some(YencBlock {
                announced_at: line.start,
                ..YencBlock::default()
            });
        } else if start.kind == Kind::Base64 && !only_once_decoded {
            self.base64 = Some(Base64Block {
                announced_at: line.start,
                from: after,
                padding: Base64Padding::default(),
                groups: Base64Groups::default(),
            });
        } else if start.kind == Kind::Uuencoded && !only_once_decoded {
            self.uuencoded.starts(line.start, after);
        }
    }

    pub const fn a_block_took_the_line(&self) -> bool {
        self.a_block_took_the_line
    }

    pub fn any_block_is_open(&self) -> bool {
        self.last_announced_of_those_open().is_some()
    }

    pub const fn a_uuencoded_block_is_open(&self) -> bool {
        self.uuencoded.open.is_some()
    }

    pub fn last_announced_of_those_open(&self) -> Option<u64> {
        let uuencoded = self.uuencoded.open.map(|block| block.announced_at);
        let base64 = self.base64.map(|block| block.announced_at);
        let yenc = self.yenc.map(|block| block.announced_at);
        uuencoded.max(base64).max(yenc)
    }

    pub const fn a_block_of_any_text_is_open(&self) -> bool {
        self.yenc.is_some()
    }

    pub fn a_blank_line_changes_nothing(&self) -> bool {
        !self.any_block_is_open() && self.quoted.is_none()
    }

    pub fn goes_on(&mut self, line: &RawLine) {
        if let Some(block) = &mut self.uuencoded.open {
            block.has_another_reading = true;
        }
        if let Some(block) = &mut self.base64 {
            block.padding.note(&line.text);
            block.groups.go_on_with_a_line_cut_anywhere();
        }
        if let Some(block) = &mut self.yenc {
            block.has_another_reading = true;
        }
    }

    pub fn end(&mut self, at: u64) {
        self.after_a_binhex_notice = false;
        self.quoted = None;
        self.uuencoded.after_a_line_of_no_data = false;
        self.uuencoded.ended(at, false, &mut self.ended);
        self.base64_ended(at, true);
        self.yenc_ended(at, true);
    }

    pub fn take_ended(&mut self) -> Vec<BlockEnded> {
        std::mem::take(&mut self.ended)
    }

    fn next_of_base64(&mut self, line: &RawLine, start: Option<Start>) -> bool {
        let Some(block) = &mut self.base64 else {
            return false;
        };
        let text = line.text.as_slice();
        if text.starts_with(BASE64_END) {
            self.base64_ended(line.start, false);
        } else if start.is_some_and(|start| start.marks == 0) || !is_base64(text) {
            self.base64_ended(line.start, true);
        } else {
            block.padding.note(&line.text);
            block.groups.note(&line.text);
            return true;
        }
        false
    }

    fn base64_ended(&mut self, to: u64, damaged: bool) {
        if let Some(block) = self.base64.take() {
            self.ended.push(BlockEnded::Block {
                block: EncodedBlock {
                    announced_at: block.announced_at,
                    from: block.from,
                    to,
                    decoded: Decoded::Base64,
                    has_another_reading: true,
                    goes_on_after_padding: block.padding.goes_on_after_it(),
                    goes_on_within_a_group: block.groups.go_on_within_one(),
                },
                damaged,
            });
        }
    }

    fn next_of_yenc(&mut self, line: &RawLine) -> bool {
        let Some(block) = &mut self.yenc else {
            return false;
        };
        let text = line.text.as_slice();
        if text.starts_with(YENC_END) {
            self.yenc_ended(line.start, text.get(YENC_END.len()) != Some(&b' '));
        } else if text.starts_with(YENC_BEGIN) {
            self.yenc_ended(line.start, true);
        } else if block.from.is_some() || !text.starts_with(YENC_PART) {
            block.from.get_or_insert(line.start);
            block.has_another_reading |=
                may_be_read_another_way(line) || text.contains(&YENC_ESCAPE);
            return true;
        }
        false
    }

    fn yenc_ended(&mut self, to: u64, damaged: bool) {
        let Some(block) = self.yenc.take() else {
            return;
        };
        if let Some(from) = block.from {
            self.ended.push(BlockEnded::Block {
                block: EncodedBlock {
                    announced_at: block.announced_at,
                    from,
                    to,
                    decoded: Decoded::YEnc,
                    has_another_reading: block.has_another_reading,
                    goes_on_after_padding: false,
                    goes_on_within_a_group: false,
                },
                damaged,
            });
        } else if damaged {
            self.ended.push(BlockEnded::Damaged {
                announced_at: block.announced_at,
            });
        }
    }
}

impl UuencodedSearch {
    fn starts(&mut self, announced_at: u64, from: u64) {
        self.after_a_line_of_no_data = false;
        self.open = Some(UuencodedBlock {
            announced_at,
            from,
            decoded_a_line: false,
            damaged: false,
            has_another_reading: false,
        });
    }

    fn next(&mut self, line: &RawLine, start: Option<Start>, ended: &mut Vec<BlockEnded>) -> bool {
        let text = line.text.as_slice();
        let Some(block) = &mut self.open else {
            if self.after_a_line_of_no_data && start.is_none() {
                self.data_after_a_line_of_no_data(line, ended);
            }
            return self.open.is_some();
        };
        match uuencoded(text) {
            UuencodedLine::Decodes => {
                block.decoded_a_line = true;
                block.has_another_reading |=
                    may_be_read_another_way(line) || lacks_blanks_at_its_end(text);
                return true;
            }
            UuencodedLine::EndsTheBlock => {
                self.after_a_line_of_no_data = !text.eq_ignore_ascii_case(UUENCODE_END);
                self.ended(line.start, false, ended);
            }
            UuencodedLine::Damaged if block.decoded_a_line => {
                block.damaged = true;
                self.ended(line.start, true, ended);
            }
            UuencodedLine::Damaged if may_be_uuencoded(text) => {
                block.damaged = true;
                block.has_another_reading |= may_be_read_another_way(line);
                ended.push(BlockEnded::Damaged {
                    announced_at: block.announced_at,
                });
            }
            UuencodedLine::Damaged if block.damaged => {
                self.after_a_line_of_no_data = true;
                self.open = None;
            }
            UuencodedLine::Damaged => block.damaged = true,
        }
        false
    }

    fn data_after_a_line_of_no_data(&mut self, line: &RawLine, ended: &mut Vec<BlockEnded>) {
        let text = line.text.as_slice();
        if text.eq_ignore_ascii_case(UUENCODE_END) {
            self.after_a_line_of_no_data = false;
        }
        if !may_be_uuencoded(text) {
            return;
        }
        self.after_a_line_of_no_data = false;
        if uuencoded(text) == UuencodedLine::Decodes {
            self.open = Some(UuencodedBlock {
                announced_at: line.start,
                from: line.start,
                decoded_a_line: true,
                damaged: true,
                has_another_reading: may_be_read_another_way(line) || lacks_blanks_at_its_end(text),
            });
        } else {
            ended.push(BlockEnded::Damaged {
                announced_at: line.start,
            });
        }
    }

    fn ended(&mut self, to: u64, damaged: bool, ended: &mut Vec<BlockEnded>) {
        let Some(block) = self.open.take() else {
            return;
        };
        if block.decoded_a_line {
            ended.push(BlockEnded::Block {
                block: EncodedBlock {
                    announced_at: block.announced_at,
                    from: block.from,
                    to,
                    decoded: Decoded::Uuencoded,
                    has_another_reading: block.has_another_reading,
                    goes_on_after_padding: false,
                    goes_on_within_a_group: false,
                },
                damaged: damaged || block.damaged,
            });
        } else if damaged {
            ended.push(BlockEnded::Damaged {
                announced_at: block.announced_at,
            });
        }
    }
}

pub fn starts_a_block(text: &[u8]) -> bool {
    start_of_a_block(text).is_some()
}

pub fn starts_encrypted_text(text: &[u8]) -> bool {
    let end = text
        .iter()
        .rposition(|byte| *byte > b' ')
        .map_or(0, |last| last.saturating_add(1));
    let line = text.get(..end).unwrap_or_default();
    line.ends_with(MARK_AROUND_A_PGP_LINE)
        && [WHOLE_PGP_MESSAGE, PART_OF_A_PGP_MESSAGE]
            .iter()
            .any(|start| contains(line, start))
}

fn starts_binhex_data(text: &[u8]) -> bool {
    without_marks_of_a_quoted_line(text).starts_with(BINHEX_DATA)
}

pub fn without_marks_of_a_quoted_line(text: &[u8]) -> &[u8] {
    let marks = text
        .iter()
        .take_while(|byte| **byte != b':' && MARKS_OF_A_QUOTED_LINE.contains(byte))
        .count();
    text.get(marks..).unwrap_or_default()
}

fn start_of_a_block(text: &[u8]) -> Option<Start> {
    let text = text.strip_prefix(BYTE_ORDER_MARK).unwrap_or(text);
    let marks = text
        .iter()
        .position(|byte| !MARKS_OF_A_QUOTED_LINE.contains(byte))?;
    let unmarked = text.get(marks..)?;
    let kind = if unmarked.starts_with(YENC_BEGIN) {
        Kind::YEnc
    } else if starts_base64_text(unmarked) {
        Kind::Base64
    } else if starts_uuencoded_text(unmarked) {
        Kind::Uuencoded
    } else {
        return None;
    };
    Some(Start { kind, marks })
}

fn holds_data_of(quoted: Start, line: &[u8]) -> bool {
    let data = line.get(quoted.marks..).unwrap_or_default();
    match quoted.kind {
        Kind::Uuencoded => uuencoded(data) == UuencodedLine::Decodes,
        Kind::Base64 => !data.trim_ascii().is_empty() && is_base64(data),
        Kind::YEnc => !data.is_empty(),
    }
}

fn is_base64(text: &[u8]) -> bool {
    text.iter().all(|byte| may_be_in_base64(*byte))
}

fn starts_base64_text(text: &[u8]) -> bool {
    if !starts_with_ignoring_case(text, BASE64_BEGIN) {
        return false;
    }
    let after = text.get(BASE64_BEGIN.len()..).unwrap_or_default();
    let after = after.strip_prefix(ENCODED_NAME).unwrap_or(after);
    after.first().is_some_and(u8::is_ascii_whitespace)
}

fn may_be_read_another_way(line: &RawLine) -> bool {
    line.cut || line.is_not_kept_as_written() || line.ended_by == b"\n\r"
}

const fn may_be_in_base64(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'=' | b' ' | b'\t')
}

const fn is_uuencoded_letter(byte: u8) -> bool {
    matches!(byte, b' '..=b'`')
}

fn may_be_uuencoded(text: &[u8]) -> bool {
    let Some((count, data)) = text.split_first() else {
        return false;
    };
    let letters = data
        .iter()
        .take_while(|byte| is_uuencoded_letter(**byte))
        .count();
    let bytes = usize::from(count.wrapping_sub(b' ') & 0x3f);
    let characters = bytes.div_ceil(3).saturating_mul(4).min(data.len());
    letters >= LETTERS_THAT_SHOW_UUENCODED_DATA
        || (is_uuencoded_letter(*count) && characters > 0 && letters >= characters)
}

fn starts_uuencoded_text(text: &[u8]) -> bool {
    if !starts_with_ignoring_case(text, UUENCODE_BEGIN) {
        return false;
    }
    let after = text.get(UUENCODE_BEGIN.len()..).unwrap_or_default();
    let after = after.strip_prefix(ENCODED_NAME).unwrap_or(after);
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

#[cfg(test)]
mod tests {
    use super::*;

    const TEXT: bool = false;
    const QUOTED_PRINTABLE: bool = true;

    struct Search {
        blocks: BlockSearch,
        at: u64,
    }

    impl Search {
        fn through(only_once_decoded: bool, lines: &[&str]) -> Self {
            let mut search = Self {
                blocks: BlockSearch::default(),
                at: 0,
            };
            for text in lines {
                let line = search.line(text);
                search
                    .blocks
                    .next(&line, line.after(), only_once_decoded, false);
            }
            search
        }

        fn line(&mut self, text: &str) -> RawLine {
            let start = self.at;
            let ends = start.saturating_add(u64::try_from(text.len()).unwrap_or(u64::MAX));
            self.at = ends.saturating_add(1);
            RawLine {
                start,
                ends,
                cut: false,
                ended_by: b"\n",
                text: text.as_bytes().to_vec(),
            }
        }

        fn ended(&mut self) -> Vec<BlockEnded> {
            self.blocks.end(self.at);
            self.blocks.take_ended()
        }
    }

    fn block(announced_at: u64, from: u64, to: u64, decoded: Decoded, damaged: bool) -> BlockEnded {
        BlockEnded::Block {
            block: EncodedBlock {
                announced_at,
                from,
                to,
                decoded,
                has_another_reading: false,
                goes_on_after_padding: false,
                goes_on_within_a_group: false,
            },
            damaged,
        }
    }

    #[test]
    fn the_part_line_of_a_yenc_block_is_no_data_and_a_later_one_is() {
        let mut search = Search::through(
            TEXT,
            &["=ybegin a", "=ypart begin=1", "kk", "k", "=yend size=3"],
        );
        assert_eq!(search.ended(), [block(0, 25, 30, Decoded::YEnc, false)]);
    }

    #[test]
    fn a_yenc_line_read_in_pieces_gives_the_block_another_reading() {
        let mut search = Search::through(TEXT, &["=ybegin a", "kk"]);
        let rest = search.line("kk");
        search.blocks.goes_on(&rest);
        assert!(matches!(
            search.ended().as_slice(),
            [BlockEnded::Block { block, .. }] if block.has_another_reading
        ));
    }

    #[test]
    fn what_a_text_leaves_open_does_not_go_on_in_the_next() {
        for open in [["> begin 644 a", ""], ["begin 644 a", "`"]] {
            let first: Vec<&str> = open.into_iter().filter(|line| !line.is_empty()).collect();
            let mut search = Search::through(TEXT, &first);
            assert_eq!(search.ended(), []);
            for text in ["> #86)C", "#86)C"] {
                let line = search.line(text);
                search.blocks.next(&line, line.after(), TEXT, false);
            }
            assert_eq!(search.ended(), [], "{open:?}");
        }
    }

    #[test]
    fn uuencoded_data_cut_short_by_other_text_is_damaged() {
        let mut search = Search::through(TEXT, &["begin 644 a", "#86)C", "words, words"]);
        assert_eq!(search.ended(), [block(0, 12, 18, Decoded::Uuencoded, true)]);
    }

    #[test]
    fn data_of_a_block_before_is_not_looked_for_after_another_starts() {
        let mut search = Search::through(
            TEXT,
            &[
                "begin 644 a",
                "`",
                "begin 644 b",
                "#86)C",
                "words, words",
                "#86)C",
            ],
        );
        assert_eq!(
            search.ended(),
            [block(14, 26, 32, Decoded::Uuencoded, true)]
        );
    }

    #[test]
    fn only_a_yenc_block_starts_in_text_still_to_be_decoded() {
        let mut search = Search::through(
            QUOTED_PRINTABLE,
            &[
                "begin-base64 644 a",
                "QUJD",
                "====",
                "begin 644 a",
                "#86)C",
                "`",
            ],
        );
        assert_eq!(search.ended(), []);
        let mut search = Search::through(QUOTED_PRINTABLE, &["=ybegin a", "kk", "=yend size=2"]);
        assert_eq!(search.ended(), [block(0, 10, 13, Decoded::YEnc, false)]);
    }

    #[test]
    fn a_blank_line_changes_something_while_a_block_is_open_or_a_quoted_one_has_started() {
        for start in ["begin 644 a", "begin-base64 644 a", "=ybegin a"] {
            let search = Search::through(TEXT, &[start]);
            assert!(search.blocks.any_block_is_open(), "{start}");
            assert!(!search.blocks.a_blank_line_changes_nothing(), "{start}");
        }
        let quoted = Search::through(TEXT, &["> begin 644 a"]);
        assert!(!quoted.blocks.any_block_is_open());
        assert!(!quoted.blocks.a_blank_line_changes_nothing());
        assert!(BlockSearch::default().a_blank_line_changes_nothing());
    }
}

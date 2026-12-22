use crate::pdf::closed_literals::ClosedLiterals;
use crate::pdf::javascript::ScriptPiece;
use crate::pdf::searchable::Searchable;
use crate::pdf::token_walk::{ReadPastLines, Token, TokenWalk};
use crate::pdf::tokens::hex_pair;

const JAVASCRIPT_NAME: &[u8] = b"/JavaScript";
const SCRIPT_KEY: &[u8] = b"/JS";
const SHORTEST_HEX_STRING: u64 = 3;

pub struct ScriptWalk<'t, T: Searchable + ?Sized> {
    text: &'t T,
    at: u64,
    end: u64,
    escapes_processed: bool,
    trailing: Option<ScriptPiece>,
    ended: bool,
    next_key: NextFound,
    read_after_the_key: Option<(u64, Option<ScriptString>)>,
    next_literal_close: NextFound,
    next_hex_close: NextFound,
    tokens: TokenWalk<'t, T>,
    values: ReadPastLines<Option<ScriptString>>,
    value_starts: ReadPastLines<u64>,
    trailing_ends: ReadPastLines<u64>,
    literals: Option<ClosedLiterals>,
}

#[derive(Clone, Copy)]
struct ScriptString {
    script: Option<ScriptPiece>,
    end: u64,
}

#[derive(Default)]
struct NextFound {
    last: Option<Found>,
    none_from: Option<u64>,
}

#[derive(Clone, Copy)]
struct Found {
    from: u64,
    at: u64,
}

impl NextFound {
    fn from(&mut self, from: u64, find: impl FnOnce() -> Option<u64>) -> Option<u64> {
        if self.none_from.is_some_and(|none_from| none_from <= from) {
            return None;
        }
        if let Some(found) = self
            .last
            .filter(|found| found.from <= from && from <= found.at)
        {
            return Some(found.at);
        }
        let found = find();
        match found {
            Some(at) => self.last = Some(Found { from, at }),
            None => self.none_from = Some(from),
        }
        found
    }
}

fn run_start<T: Searchable + ?Sized>(
    text: &T,
    starts: &mut ReadPastLines<u64>,
    run_end: Token,
    no_earlier_than: u64,
    in_the_run: fn(u8) -> bool,
) -> u64 {
    if let Some(start) = starts.read(run_end) {
        return start.max(no_earlier_than);
    }
    let mut start = run_end.at;
    while start > no_earlier_than && in_the_run(text.byte_or_nul(start.saturating_sub(1))) {
        start = start.saturating_sub(1);
    }
    starts.keep(run_end, start);
    start
}

impl<'t, T: Searchable + ?Sized> ScriptWalk<'t, T> {
    pub fn new(text: &'t T, start: u64, size: u64, escapes_processed: bool) -> Self {
        let end = start.saturating_add(size);
        Self {
            text,
            at: start,
            end,
            escapes_processed,
            trailing: None,
            ended: false,
            next_key: NextFound::default(),
            read_after_the_key: None,
            next_literal_close: NextFound::default(),
            next_hex_close: NextFound::default(),
            tokens: TokenWalk::until(text, end),
            values: ReadPastLines::default(),
            value_starts: ReadPastLines::default(),
            trailing_ends: ReadPastLines::default(),
            literals: None,
        }
    }

    pub fn next_piece(&mut self) -> Option<ScriptPiece> {
        if let Some(trailing) = self.trailing.take() {
            return Some(trailing);
        }
        while !self.ended {
            let Some(name) = self.text.find(JAVASCRIPT_NAME, self.at, self.end) else {
                self.ended = true;
                break;
            };
            self.at = name.saturating_add(Searchable::length(JAVASCRIPT_NAME));
            let mut script = None;
            if let Some(string) = self.next_script_string() {
                self.at = string.end;
                script = string.script;
            }
            if script.is_some() && self.at < self.end {
                self.trailing = self.trailing_piece();
            }
            self.ended = self.at >= self.end;
            if script.is_some() {
                return script;
            }
        }
        None
    }

    fn next_script_string(&mut self) -> Option<ScriptString> {
        let (text, from, end) = (self.text, self.at, self.end);
        let key = self
            .next_key
            .from(from, || text.find(SCRIPT_KEY, from, end))?;
        if let Some((_, string)) = self.read_after_the_key.filter(|(read, _)| *read == key) {
            return string;
        }
        let string = self.script_string_after(key);
        self.read_after_the_key = Some((key, string));
        string
    }

    fn script_string_after(&mut self, key: u64) -> Option<ScriptString> {
        let (text, end) = (self.text, self.end);
        let object = self.tokens.next_object(key.checked_add(1)?)?;
        let value = Token {
            at: run_start(text, &mut self.value_starts, object, key, |byte| {
                matches!(byte, b'<' | b'\n')
            }),
            ..object
        };
        if let Some(string) = self.values.read(value) {
            return string;
        }
        let string = match text.byte(value.at) {
            Some(b'(') => self.literal_string(value.at),
            Some(b'<') if end.saturating_sub(value.at) >= SHORTEST_HEX_STRING => {
                self.hex_string(value.at)
            }
            _ => None,
        };
        self.values.keep(value, string);
        string
    }

    fn literal_string(&mut self, open: u64) -> Option<ScriptString> {
        if let Some(literals) = self.literals.as_mut()
            && !literals.closes_after(self.text, open)
        {
            return None;
        }
        let start = open.checked_add(1)?;
        let last = self.end.checked_sub(1)?;
        let Some(close) = self.literal_close(start, last) else {
            self.literals = Some(ClosedLiterals::between(self.text, self.at, last));
            return None;
        };
        let script = if self.escapes_processed {
            ScriptPiece::Unescaped {
                from: start,
                end: close,
            }
        } else {
            let before_a_nul = self.text.find_byte(0, start, close).unwrap_or(close);
            copied(self.text, start, before_a_nul)
        };
        Some(ScriptString {
            script: Some(script),
            end: close.checked_add(1)?,
        })
    }

    fn literal_close(&self, start: u64, last: u64) -> Option<u64> {
        let mut depth = 1u64;
        let mut at = start;
        while at < last {
            match self.text.byte_or_nul(at) {
                b'(' => depth = depth.saturating_add(1),
                b')' if depth == 1 => return Some(at),
                b')' => depth = depth.saturating_sub(1),
                b'\\' => at = at.saturating_add(1),
                _ => {}
            }
            at = at.saturating_add(1);
        }
        None
    }

    fn hex_string(&mut self, open: u64) -> Option<ScriptString> {
        let (text, end) = (self.text, self.end);
        let mut start = open.checked_add(1)?;
        while start < end && text.byte(start) == Some(b'\n') {
            start = start.checked_add(1)?;
        }
        if start >= end {
            return None;
        }
        let from = start.checked_add(1)?;
        let close = self
            .next_hex_close
            .from(from, || text.find_byte(b'>', from, end))?;
        Some(ScriptString {
            script: hex_script(text, start, close),
            end: close,
        })
    }

    fn trailing_piece(&mut self) -> Option<ScriptPiece> {
        let (text, at, end) = (self.text, self.at, self.end);
        let object = self.tokens.next_object(at).unwrap_or(Token {
            at: end.saturating_sub(1),
            past_lines: true,
        });
        let close = self
            .next_literal_close
            .from(at, || text.find_byte(b')', at, end))
            .filter(|close| *close < object.at);
        let unstripped = Token {
            at: close.unwrap_or(object.at),
            ..object
        };
        let piece_end = run_start(text, &mut self.trailing_ends, unstripped, at, |byte| {
            byte == b' '
        });
        (piece_end > at).then(|| copied(text, at.saturating_sub(1), piece_end))
    }
}

fn copied<T: Searchable + ?Sized>(text: &T, from: u64, end: u64) -> ScriptPiece {
    ScriptPiece::Copied {
        from,
        length: end.min(text.length()).saturating_sub(from),
    }
}

fn hex_script<T: Searchable + ?Sized>(text: &T, start: u64, close: u64) -> Option<ScriptPiece> {
    let mut pairs_before_a_nul = None;
    let mut pairs = 0u64;
    let mut at = start;
    while at < close {
        let value = hex_pair(text.byte_or_nul(at), text.byte_or_nul(at.saturating_add(1)))?;
        if value == 0 && pairs_before_a_nul.is_none() {
            pairs_before_a_nul = Some(pairs);
        }
        pairs = pairs.saturating_add(1);
        at = at.saturating_add(2);
    }
    Some(ScriptPiece::HexDecoded {
        from: start,
        pairs: pairs_before_a_nul.unwrap_or(pairs),
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]

    use super::ScriptWalk;
    use crate::pdf::drawn_texts::{CountedBytes, drawing, drawn_runs, text_of};
    use crate::pdf::javascript::ScriptPiece;
    use crate::pdf::searchable::Searchable;

    mod searching_afresh_from_every_name {
        use crate::pdf::javascript::ScriptPiece;
        use crate::pdf::searchable::Searchable;
        use crate::pdf::tokens::{dictionary_value, next_object};

        use super::super::{JAVASCRIPT_NAME, SCRIPT_KEY, copied, hex_script};

        const SHORTEST_HEX_STRING: i64 = 3;

        pub struct ScriptWalk {
            at: u64,
            left: i64,
            trailing: Option<ScriptPiece>,
            ended: bool,
            escapes_processed: bool,
        }

        impl ScriptWalk {
            pub fn new(start: u64, size: u64, escapes_processed: bool) -> Self {
                Self {
                    at: start,
                    left: i64::try_from(size).unwrap_or(i64::MAX),
                    trailing: None,
                    ended: false,
                    escapes_processed,
                }
            }

            pub fn next_piece<T: Searchable + ?Sized>(&mut self, text: &T) -> Option<ScriptPiece> {
                if let Some(trailing) = self.trailing.take() {
                    return Some(trailing);
                }
                while !self.ended {
                    let name = text.find(
                        JAVASCRIPT_NAME,
                        self.at,
                        self.at.saturating_add(self.left.unsigned_abs()),
                    );
                    let Some(name) = name else {
                        self.ended = true;
                        break;
                    };
                    self.left = self
                        .left
                        .saturating_sub(distance(self.at, name).saturating_add(11));
                    self.at = name.saturating_add(11);
                    let (script, ended_at) =
                        script_string(text, self.at, self.left, self.escapes_processed);
                    self.left = self.left.saturating_sub(distance(self.at, ended_at));
                    self.at = ended_at;
                    if script.is_some() && self.left > 0 {
                        self.trailing = trailing(text, self.at, self.left);
                    }
                    if self.left <= 0 {
                        self.ended = true;
                    }
                    if script.is_some() {
                        return script;
                    }
                }
                None
            }
        }

        fn trailing<T: Searchable + ?Sized>(text: &T, at: u64, left: i64) -> Option<ScriptPiece> {
            let span = left.unsigned_abs();
            let mut end = next_object(text, at, span)
                .unwrap_or_else(|| at.saturating_add(span).saturating_sub(1));
            if let Some(close) = text.find_byte(b')', at, at.saturating_add(span))
                && close < end
            {
                end = close;
            }
            while end > at && text.byte(end.saturating_sub(1)) == Some(b' ') {
                end = end.saturating_sub(1);
            }
            (end > at).then(|| {
                let from = at.saturating_sub(1);
                copied(text, from, end)
            })
        }

        fn distance(from: u64, to: u64) -> i64 {
            i64::try_from(to.saturating_sub(from)).unwrap_or(i64::MAX)
        }

        fn script_string<T: Searchable + ?Sized>(
            text: &T,
            from: u64,
            length: i64,
            escapes_processed: bool,
        ) -> (Option<ScriptPiece>, u64) {
            let Some(value) = dictionary_value(text, from, length, SCRIPT_KEY) else {
                return (None, from);
            };
            if value.left <= 0 {
                return (None, from);
            }
            match text.byte(value.at) {
                Some(b'(') => literal_string(text, value.at, value.left, escapes_processed)
                    .map_or((None, from), |(script, end)| (Some(script), end)),
                Some(b'<') if value.left >= SHORTEST_HEX_STRING => {
                    match hex_string_close(text, value.at, value.left) {
                        Some((start, close)) => (hex_script(text, start, close), close),
                        None => (None, from),
                    }
                }
                _ => (None, from),
            }
        }

        fn literal_string<T: Searchable + ?Sized>(
            text: &T,
            open: u64,
            length: i64,
            escapes_processed: bool,
        ) -> Option<(ScriptPiece, u64)> {
            let start = open.checked_add(1)?;
            let mut at = start;
            let mut left = length.checked_sub(1)?;
            let mut depth = 1u64;
            while depth > 0 && left > 0 {
                match text.byte_or_nul(at) {
                    b'(' => depth = depth.saturating_add(1),
                    b')' => depth = depth.saturating_sub(1),
                    b'\\' => {
                        at = at.saturating_add(1);
                        left = left.saturating_sub(1);
                    }
                    _ => {}
                }
                at = at.saturating_add(1);
                left = left.saturating_sub(1);
            }
            if left <= 0 {
                return None;
            }
            let end = at;
            let content_end = at.checked_sub(1)?;
            if escapes_processed {
                return Some((
                    ScriptPiece::Unescaped {
                        from: start,
                        end: content_end,
                    },
                    end,
                ));
            }
            let before_a_nul = text
                .find_byte(0, start, content_end)
                .unwrap_or(content_end)
                .max(start);
            Some((copied(text, start, before_a_nul), end))
        }

        fn hex_string_close<T: Searchable + ?Sized>(
            text: &T,
            open: u64,
            length: i64,
        ) -> Option<(u64, u64)> {
            let mut start = open.checked_add(1)?;
            let mut left = length.checked_sub(1)?;
            while left > 0 && text.byte(start) == Some(b'\n') {
                start = start.checked_add(1)?;
                left = left.checked_sub(1)?;
            }
            if left <= 0 {
                return None;
            }
            let search_from = start.checked_add(1)?;
            let search_length = u64::try_from(left.checked_sub(1)?).ok()?;
            let close =
                text.find_byte(b'>', search_from, search_from.saturating_add(search_length))?;
            Some((start, close))
        }
    }

    use searching_afresh_from_every_name::ScriptWalk as WalkSearchingAfresh;

    fn pieces<T: Searchable + ?Sized>(
        text: &T,
        start: u64,
        size: u64,
        escapes_processed: bool,
    ) -> Vec<ScriptPiece> {
        let mut walk = ScriptWalk::new(text, start, size, escapes_processed);
        std::iter::from_fn(|| walk.next_piece()).collect()
    }

    const PIECES: [&[u8]; 20] = [
        b"/JavaScript",
        b"/JavaScript",
        b"/JS",
        b"/JS",
        b"/JS(",
        b"/JS<",
        b"(",
        b")",
        b")",
        b"<",
        b">",
        b"%",
        b"\n",
        b"\r",
        b" ",
        b"\\",
        b"41",
        b"4",
        b"\0",
        b"/",
    ];

    #[test]
    fn the_scripts_found_are_those_searching_afresh_from_every_name_finds() {
        let mut drawn = drawing(7);
        let mut found = 0usize;
        for round in 0..300_000 {
            let choices = 4 + drawn(PIECES.len() - 3);
            let mut text = Vec::new();
            for _ in 0..=drawn(24) {
                text.extend_from_slice(PIECES.get(drawn(choices)).unwrap());
            }
            let start = u64::try_from(drawn(3))
                .unwrap()
                .min(text.as_slice().length());
            let size =
                (text.as_slice().length() - start).saturating_sub(u64::try_from(drawn(4)).unwrap());
            for escapes_processed in [false, true] {
                let mut afresh = WalkSearchingAfresh::new(start, size, escapes_processed);
                let expected: Vec<ScriptPiece> =
                    std::iter::from_fn(|| afresh.next_piece(text.as_slice())).collect();
                found += expected.len();
                assert_eq!(
                    pieces(text.as_slice(), start, size, escapes_processed),
                    expected,
                    "round {round}: {:?} from {start}, {size} bytes",
                    String::from_utf8_lossy(&text)
                );
            }
        }
        assert!(found > 40_000, "{found} pieces compared");
    }

    type Shape = (
        &'static str,
        fn(usize, &dyn Fn(&str, usize) -> String) -> String,
    );

    const MOST_READS_OF_A_BYTE: u64 = 12;

    fn bytes_read_finding_scripts_in(text: &[u8]) -> u64 {
        let counted = CountedBytes::of(text);
        pieces(&counted, 0, text.length(), false);
        counted.read()
    }

    #[test]
    fn no_repeated_run_of_drawn_pieces_is_read_out_of_proportion_to_its_length() {
        let mut drawn = drawing(11);
        for _ in 0..20_000 {
            let runs = drawn_runs(&PIECES, &mut drawn);
            let text = text_of(&runs);
            let read = bytes_read_finding_scripts_in(&text);
            let length = text.as_slice().length();
            assert!(
                read <= MOST_READS_OF_A_BYTE * length,
                "{read} bytes read of {length}: {runs:?}"
            );
        }
    }

    #[test]
    fn finding_the_scripts_reads_bytes_in_proportion_to_the_object() {
        let repeated = |unit: &str, count: usize| unit.repeat(count);
        let shapes: [Shape; 15] = [
            (
                "keys on one comment line before a string far after it",
                |n, of| of("/JavaScript/JS%", n) + "\n <" + &of("\n", 8 * n) + "x",
            ),
            ("names with no key", |n, of| of("/JavaScript ", n)),
            ("names long before a key", |n, of| {
                of("/JavaScript ", n) + "/JS 1"
            }),
            ("literals never closed", |n, of| of("/JavaScript/JS(", n)),
            ("names before one literal never closed", |n, of| {
                of("/JavaScript ", n) + "/JS(" + &of("x", 8 * n)
            }),
            ("literals never closed for an escape", |n, of| {
                of("/JavaScript/JS(\\)", n)
            }),
            ("hexadecimal strings never closed", |n, of| {
                of("/JavaScript/JS<41 ", n)
            }),
            ("names before one string opened by line ends", |n, of| {
                of("/JavaScript ", n) + "/JS<" + &of("\n", 8 * n)
            }),
            ("names before a value after line ends", |n, of| {
                of("/JavaScript ", n) + "/JS" + &of("\n", 8 * n) + "x"
            }),
            ("keys on one comment line", |n, of| {
                of("/JavaScript/JS%", n) + "\n1"
            }),
            ("scripts before comment lines", |n, of| {
                of("/JavaScript/JS<41>%", n) + &of("\n% (", 4 * n)
            }),
            ("scripts before spaces and a close", |n, of| {
                of("/JavaScript/JS<41>%", n) + &of(" ", 8 * n) + ")"
            }),
            ("scripts with no close after them", |n, of| {
                of("/JavaScript/JS<41>", n)
            }),
            (
                "near strings between names for one past a comment",
                |n, of| of("/JavaScript/JS%/JavaScript/JS<41>", n) + "\n<" + &of("\n", 8 * n),
            ),
            ("near spaces between scripts before far ones", |n, of| {
                of("/JavaScript/JS<41>%/JavaScript/JS<41> x", n) + &of(" ", 8 * n) + "\n1"
            }),
        ];
        for (shape, built) in shapes {
            for names in [2_000usize, 4_000, 8_000] {
                let text = built(names, &repeated).into_bytes();
                let length = text.as_slice().length();
                let read = bytes_read_finding_scripts_in(&text);
                assert!(
                    read <= MOST_READS_OF_A_BYTE * length,
                    "{shape}: {read} bytes read of {length}"
                );
            }
        }
    }
}

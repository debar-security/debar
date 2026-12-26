use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap, VecDeque};

use debar_matching::{ByteWork, SetupWork, WorkMeter};
use debar_platform::input::{InputError, ObjectBytes};

use crate::held_bytes::{BoundedMemory, ChargedRoom};
use crate::ole2::codepages::{
    Codepage, ConversionCheck, Converter, Decoding, Losses, TextStart, work_of_converting,
};
use crate::ole2::compressed_container::{
    ContainerBytes, Decompressed, Decompression, TEXT_BYTES_BEFORE_A_WINDOW_STAYS_OPEN,
};
use crate::ole2::source_decompression::{Ending, SourceDecompression, SourceReading};

const CONTAINER_BLOCK_BYTES: u64 = 64 * 1024;
const TEXT_HELD_BYTES: u64 = 512;
const ONE_WALK_BEGUN: SetupWork = SetupWork::DocumentWalk {
    objects_read: 6,
    bytes_examined: 0,
    searches: 0,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct TextAt {
    pub offset: u32,
    pub codepage: Codepage,
}

impl TextAt {
    pub const FIRST_IN_ORDER: Self = Self {
        offset: 0,
        codepage: Codepage(0),
    };
}

#[derive(Debug, Clone)]
pub enum Verdict {
    Damaged,
    Empty,
    Undecodable,
    Converts(Converter),
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum SourceDamage {
    #[default]
    None,
    CopiesFromBeforeItsStart,
    LeavesSourceUnread,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChunksTaken {
    AsTheFormatDefines,
    Otherwise,
}

#[derive(Debug, Clone)]
pub struct Check {
    pub verdict: Verdict,
    pub kept: u64,
    pub cut_by_the_module_size: bool,
    pub damaged_where_it_was_read: bool,
    pub copies_from_before_its_start: bool,
    pub chunks_taken: ChunksTaken,
    pub losses: Losses,
}

impl Check {
    pub const fn damage(&self) -> SourceDamage {
        if matches!(self.verdict, Verdict::Damaged) || self.damaged_where_it_was_read {
            SourceDamage::LeavesSourceUnread
        } else if self.copies_from_before_its_start {
            SourceDamage::CopiesFromBeforeItsStart
        } else {
            SourceDamage::None
        }
    }

    fn without_text(verdict: Verdict, cut_by_the_module_size: bool) -> Self {
        Self {
            verdict,
            kept: 0,
            cut_by_the_module_size,
            damaged_where_it_was_read: !cut_by_the_module_size,
            copies_from_before_its_start: false,
            chunks_taken: ChunksTaken::AsTheFormatDefines,
            losses: Losses::default(),
        }
    }
}

pub struct TextsChecked {
    checks: BTreeMap<TextAt, Check>,
    _held: ChargedRoom,
}

impl TextsChecked {
    pub fn at(&self, text: TextAt) -> Option<&Check> {
        self.checks.get(&text)
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Checking<'c> {
    pub reading: SourceReading,
    pub decoding: Decoding,
    pub largest_text: u64,
    pub stream_length: u64,
    pub work: &'c WorkMeter,
    pub memory: &'c BoundedMemory,
}

impl Checking<'_> {
    pub fn texts_of(
        self,
        stream: &dyn ObjectBytes,
        texts: &[TextAt],
    ) -> Result<Option<TextsChecked>, InputError> {
        let count = u64::try_from(texts.len()).unwrap_or(u64::MAX);
        let Some(held) = self.memory.room_for(count.saturating_mul(TEXT_HELD_BYTES)) else {
            return Ok(None);
        };
        let mut waiting: VecDeque<TextAt> = texts.iter().copied().collect();
        waiting.make_contiguous().sort_unstable();
        let mut sweep = Sweep {
            checking: self,
            container: ContainerBlocks::of(stream),
            waiting,
            walks: BTreeMap::new(),
            walks_begun: 0,
            checks: BTreeMap::new(),
            copying_from_before_their_start: BTreeSet::new(),
            read_otherwise: BTreeSet::new(),
        };
        while sweep.goes_on()? {}
        for (text, check) in &mut sweep.checks {
            check.copies_from_before_its_start =
                sweep.copying_from_before_their_start.contains(text);
            if sweep.read_otherwise.contains(text) {
                check.chunks_taken = ChunksTaken::Otherwise;
            }
        }
        Ok(Some(TextsChecked {
            checks: sweep.checks,
            _held: held,
        }))
    }
}

struct Sweep<'c, 's> {
    checking: Checking<'c>,
    container: ContainerBlocks<'s>,
    waiting: VecDeque<TextAt>,
    walks: BTreeMap<(u64, u64), Box<Walk>>,
    walks_begun: u64,
    checks: BTreeMap<TextAt, Check>,
    copying_from_before_their_start: BTreeSet<TextAt>,
    read_otherwise: BTreeSet<TextAt>,
}

impl Sweep<'_, '_> {
    fn goes_on(&mut self) -> Result<bool, InputError> {
        self.begin_what_starts_before_every_walk()?;
        let Some((_, mut walk)) = self.walks.pop_first() else {
            return Ok(false);
        };
        let advanced = walk.advanced(&mut self.container, self.checking, &mut self.checks)?;
        if walk.decompression.copied_from_before_its_start() {
            self.copying_from_before_their_start
                .extend(walk.begun_with_it.drain(..));
        }
        if walk.decompression.took_a_chunk_otherwise() {
            self.read_otherwise.extend(walk.read_alike.drain(..));
            walk.decompression.forget_the_chunks_taken_otherwise();
        }
        if advanced == Advanced::ToTheEnd {
            return Ok(true);
        }
        let at = walk.decompression.position();
        for (_, other) in self.walks.range_mut((at, 0)..=(at, u64::MAX)) {
            if walk.goes_on_as(other, self.checking)? {
                other.take_over(*walk);
                return Ok(true);
            }
        }
        self.keep(walk);
        Ok(true)
    }

    fn begin_what_starts_before_every_walk(&mut self) -> Result<(), InputError> {
        while let Some(text) = self.waiting.front().copied() {
            let begun = SourceDecompression::from(
                self.checking.reading,
                u64::from(text.offset),
                self.checking.work.clone(),
            );
            let first = self.walks.first_key_value().map(|((at, _), _)| *at);
            if first.is_some_and(|first| first < begun.position()) {
                return Ok(());
            }
            let held = self.checking.memory.room_for(Walk::HELD_BYTES);
            if held.is_none() && first.is_some() {
                return Ok(());
            }
            self.checking
                .work
                .charge_setup_within_the_budget(ONE_WALK_BEGUN)?;
            let mut walk = Box::new(Walk {
                decompression: begun,
                begun_with_it: Vec::new(),
                read_alike: Vec::new(),
                conversions: Vec::new(),
                cut: Vec::new(),
                _held: held,
            });
            while let Some(text) = self.waiting.pop_front_if(|next| next.offset == text.offset) {
                walk.begun_with_it.push(text);
                walk.read_alike.push(text);
                walk.conversions.push(Conversion::of(text));
            }
            self.keep(walk);
        }
        Ok(())
    }

    fn keep(&mut self, walk: Box<Walk>) {
        self.walks_begun = self.walks_begun.saturating_add(1);
        self.walks
            .insert((walk.decompression.position(), self.walks_begun), walk);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Advanced {
    ByAWindow,
    ToTheEnd,
}

struct Walk {
    decompression: SourceDecompression,
    begun_with_it: Vec<TextAt>,
    read_alike: Vec<TextAt>,
    conversions: Vec<Conversion>,
    cut: Vec<(TextAt, Check)>,
    _held: Option<ChargedRoom>,
}

impl Walk {
    const HELD_BYTES: u64 = 8 * 1024;

    fn advanced(
        &mut self,
        container: &mut dyn ContainerBytes,
        checking: Checking<'_>,
        checks: &mut BTreeMap<TextAt, Check>,
    ) -> Result<Advanced, InputError> {
        match self.decompression.next(container)? {
            Decompressed::Chunk(window) => {
                for conversion in &mut self.conversions {
                    conversion.leave_out_the_longer(window.len(), checking, &mut self.cut);
                    conversion.take(window, checking.work)?;
                }
                self.conversions
                    .retain(|conversion| !conversion.texts.is_empty());
                if self.conversions.is_empty() {
                    self.decompression.keep_no_more_bytes();
                }
                self.join_what_reads_on_alike();
                Ok(Advanced::ByAWindow)
            }
            Decompressed::End(tail) => {
                if !tail.is_empty() {
                    for conversion in &mut self.conversions {
                        conversion.leave_out_the_longer(tail.len(), checking, &mut self.cut);
                        conversion.take(tail, checking.work)?;
                    }
                    for (_, check) in &mut self.cut {
                        *check = Check::without_text(Verdict::Empty, true);
                    }
                }
                let ending = self.decompression.ending(checking.stream_length);
                let of_the_cut = match checking.reading {
                    SourceReading::AsTheReference => ending,
                    SourceReading::AsTheFormatDefines => Ending::Whole,
                };
                let checked = self
                    .conversions
                    .iter()
                    .flat_map(|conversion| conversion.checks_of_every_text(checking))
                    .map(|checked| (checked, ending))
                    .chain(self.cut.drain(..).map(|checked| (checked, of_the_cut)));
                checks.extend(checked.map(|((text, mut check), ending)| {
                    check.damaged_where_it_was_read = match ending {
                        Ending::Damaged => true,
                        Ending::NotCut => check.damaged_where_it_was_read,
                        Ending::Whole => false,
                    };
                    (text, check)
                }));
                Ok(Advanced::ToTheEnd)
            }
            Decompressed::Damaged => {
                let converting = self
                    .conversions
                    .iter()
                    .flat_map(|conversion| &conversion.texts)
                    .map(|Reverse(text)| text.text);
                checks.extend(
                    converting
                        .chain(self.cut.iter().map(|(text, _)| *text))
                        .map(|text| (text, Check::without_text(Verdict::Damaged, false))),
                );
                Ok(Advanced::ToTheEnd)
            }
        }
    }

    fn goes_on_as(&self, other: &Self, checking: Checking<'_>) -> Result<bool, InputError> {
        match (&self.decompression, &other.decompression) {
            (
                SourceDecompression::AsTheReference(own),
                SourceDecompression::AsTheReference(its),
            ) => {
                if checking.largest_text >= TEXT_BYTES_BEFORE_A_WINDOW_STAYS_OPEN {
                    return Ok(false);
                }
                checking.work.charge_bytes_within_the_budget(
                    ByteWork::Searched,
                    Decompression::BYTES_COMPARED,
                )?;
                Ok(own.goes_on_as(its))
            }
            (
                SourceDecompression::AsTheFormatDefines(own),
                SourceDecompression::AsTheFormatDefines(its),
            ) => Ok(own.goes_on_as(its)),
            (
                SourceDecompression::AsTheReference(_),
                SourceDecompression::AsTheFormatDefines(_),
            )
            | (
                SourceDecompression::AsTheFormatDefines(_),
                SourceDecompression::AsTheReference(_),
            ) => Ok(false),
        }
    }

    fn take_over(&mut self, other: Self) {
        if other.decompression.began_after(&self.decompression) {
            self.decompression = other.decompression;
        }
        self.begun_with_it.clear();
        let (mut fewer, mut more) = (other.read_alike, std::mem::take(&mut self.read_alike));
        if fewer.len() > more.len() {
            std::mem::swap(&mut fewer, &mut more);
        }
        more.append(&mut fewer);
        self.read_alike = more;
        self.conversions.extend(other.conversions);
        self.cut.extend(other.cut);
        self.join_what_reads_on_alike();
    }

    fn join_what_reads_on_alike(&mut self) {
        if self.conversions.len() < 2 {
            return;
        }
        let mut apart: Vec<Conversion> = Vec::with_capacity(self.conversions.len());
        for conversion in self.conversions.drain(..) {
            match apart
                .iter_mut()
                .find(|other| other.check.reads_on_as(&conversion.check))
            {
                Some(other) => other.take_over(conversion),
                None => apart.push(conversion),
            }
        }
        self.conversions = apart;
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Text {
    start: TextStart,
    text: TextAt,
}

struct Conversion {
    check: ConversionCheck,
    texts: BinaryHeap<Reverse<Text>>,
}

impl Conversion {
    fn of(text: TextAt) -> Self {
        Self {
            check: ConversionCheck::new(text.codepage),
            texts: BinaryHeap::from([Reverse(Text {
                start: TextStart::default(),
                text,
            })]),
        }
    }

    fn leave_out_the_longer(
        &mut self,
        bytes: usize,
        checking: Checking<'_>,
        cut: &mut Vec<(TextAt, Check)>,
    ) {
        while let Some(Reverse(longest)) = self.texts.peek() {
            let length = self.check.since(longest.start).length();
            let after = length.saturating_add(u64::try_from(bytes).unwrap_or(u64::MAX));
            if after <= checking.largest_text {
                return;
            }
            let check = self.check_of(longest, true, checking);
            cut.push((longest.text, check));
            self.texts.pop();
        }
    }

    fn take(&mut self, bytes: &[u8], work: &WorkMeter) -> Result<(), InputError> {
        if self.texts.is_empty() {
            return Ok(());
        }
        work.charge_setup_within_the_budget(work_of_converting(bytes, self.check.codepage()))?;
        self.check.take(bytes);
        Ok(())
    }

    fn check_of(&self, text: &Text, cut_by_the_module_size: bool, checking: Checking<'_>) -> Check {
        let checked = self.check.since(text.start);
        let kept = checked.length();
        if kept == 0 {
            return Check::without_text(Verdict::Empty, cut_by_the_module_size);
        }
        let converts_within = checked.allocates_within(checking.largest_text);
        let (converter, losses) = checked.finish(checking.decoding);
        Check {
            verdict: converter
                .filter(|_| converts_within)
                .map_or(Verdict::Undecodable, Verdict::Converts),
            kept,
            cut_by_the_module_size: cut_by_the_module_size || !converts_within,
            damaged_where_it_was_read: false,
            copies_from_before_its_start: false,
            chunks_taken: ChunksTaken::AsTheFormatDefines,
            losses,
        }
    }

    fn checks_of_every_text(
        &self,
        checking: Checking<'_>,
    ) -> impl Iterator<Item = (TextAt, Check)> {
        self.texts
            .iter()
            .map(move |Reverse(text)| (text.text, self.check_of(text, false, checking)))
    }

    fn take_over(&mut self, other: Self) {
        let mut other = other;
        if other.texts.len() > self.texts.len() {
            std::mem::swap(self, &mut other);
        }
        let Self { check, texts } = other;
        self.texts
            .extend(texts.into_iter().map(|Reverse(Text { start, text })| {
                Reverse(Text {
                    start: start.moved_from(&check, &self.check),
                    text,
                })
            }));
    }
}

struct ContainerBlocks<'s> {
    stream: &'s dyn ObjectBytes,
    recent: Block,
    earlier: Block,
}

#[derive(Default)]
struct Block {
    from: u64,
    bytes: Vec<u8>,
}

impl Block {
    fn byte(&self, at: u64) -> Option<u8> {
        let within = usize::try_from(at.checked_sub(self.from)?).ok()?;
        self.bytes.get(within).copied()
    }
}

impl<'s> ContainerBlocks<'s> {
    fn of(stream: &'s dyn ObjectBytes) -> Self {
        Self {
            stream,
            recent: Block::default(),
            earlier: Block::default(),
        }
    }
}

impl ContainerBytes for ContainerBlocks<'_> {
    fn byte(&mut self, at: u64) -> Result<Option<u8>, InputError> {
        if let Some(byte) = self.recent.byte(at) {
            return Ok(Some(byte));
        }
        std::mem::swap(&mut self.recent, &mut self.earlier);
        if let Some(byte) = self.recent.byte(at) {
            return Ok(Some(byte));
        }
        if at >= self.stream.length() {
            return Ok(None);
        }
        let from = at.saturating_sub(at % CONTAINER_BLOCK_BYTES);
        let wanted = self
            .stream
            .length()
            .saturating_sub(from)
            .min(CONTAINER_BLOCK_BYTES);
        self.recent.from = from;
        self.recent
            .bytes
            .resize(usize::try_from(wanted).unwrap_or(0), 0);
        self.stream.read_at(from, &mut self.recent.bytes)?;
        Ok(self.recent.byte(at))
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects
    )]

    use debar_matching::WorkMeter;
    use debar_platform::input::ObjectBytes as _;

    use super::{Checking, SourceDamage, SourceReading, TextAt};
    use crate::held_bytes::BoundedMemory;
    use crate::ole2::codepages::{Codepage, Decoding};

    const CODEPAGES: [u16; 12] = [
        932, 1200, 1252, 1255, 1258, 12000, 50221, 50225, 54936, 65000, 65001, 999,
    ];

    struct Picks(u64);

    impl Picks {
        fn below(&mut self, most: usize) -> usize {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            usize::try_from(self.0 % u64::try_from(most).unwrap()).unwrap()
        }
    }

    fn window_of(picks: &mut Picks, units: &[&[u8]]) -> Vec<u8> {
        let mut text = Vec::new();
        while text.len() < 16 {
            text.extend_from_slice(units[picks.below(units.len())]);
        }
        text.truncate(16);
        text
    }

    const NO_HEADER: u16 = 0;
    const HEADER_OF_A_WINDOW: u16 = 0xb000 | (2 + 2 * 9 + 3 - 3);

    fn container_of_windows(windows: &[Vec<u8>], tail: &[u8]) -> (Vec<u8>, Vec<u32>) {
        container_of_windows_headed(NO_HEADER, windows, tail)
    }

    fn container_of_windows_headed(
        header: u16,
        windows: &[Vec<u8>],
        tail: &[u8],
    ) -> (Vec<u8>, Vec<u32>) {
        let mut container = vec![0x01];
        let mut starts = Vec::new();
        for (at, window) in windows.iter().enumerate() {
            starts.push(u32::try_from(container.len() - 1).unwrap());
            container.extend_from_slice(&header.to_le_bytes());
            container.push(0);
            container.extend_from_slice(&window[..8]);
            container.push(0);
            container.extend_from_slice(&window[8..]);
            container.push(1);
            let length = 4096u16 - 16 - 3;
            container.extend_from_slice(&copy_of_the_first_sixteen(length));
            let last = at + 1 == windows.len();
            if last {
                container.extend_from_slice(tail);
            }
        }
        (container, starts)
    }

    fn copy_of_the_first_sixteen(length: u16) -> [u8; 2] {
        ((15u16 << 12) | length).to_le_bytes()
    }

    fn checked(
        container: &[u8],
        texts: &[TextAt],
        largest_text: u64,
        work: &WorkMeter,
    ) -> Vec<String> {
        checked_as(
            SourceReading::AsTheReference,
            container,
            texts,
            largest_text,
            work,
        )
    }

    fn checked_as(
        reading: SourceReading,
        container: &[u8],
        texts: &[TextAt],
        largest_text: u64,
        work: &WorkMeter,
    ) -> Vec<String> {
        let memory = BoundedMemory::bounded_by(None);
        let checking = Checking {
            reading,
            decoding: Decoding::AsTheReference,
            largest_text,
            stream_length: container.length(),
            work,
            memory: &memory,
        };
        let checked = checking.texts_of(&container, texts).unwrap().unwrap();
        texts
            .iter()
            .map(|text| format!("{:?}", checked.at(*text).unwrap()))
            .collect()
    }

    const UNITS: &[&[u8]] = &[
        b"Sub a()",
        b"\x82\xa0",
        b"\\",
        b"a\xcc",
        b"\xf9\xcc\xd1",
        b"\x1b$B$\"",
        b"\x1b(B",
        b"\x0e",
        b"\x0f",
        b"+AGE-",
        b"a\0",
        b"\xe2\x82\xac",
        b"\x81\x30\x81\x30",
        b"\0\0",
    ];

    #[test]
    fn texts_checked_together_are_checked_as_each_is_alone() {
        let mut picks = Picks(0x9e37_79b9_7f4a_7c15);
        for case in 0..60 {
            let few_units = &UNITS[picks.below(UNITS.len())..];
            let units = if case % 3 == 0 {
                UNITS
            } else {
                &few_units[..1]
            };
            let windows: Vec<Vec<u8>> = (0..=picks.below(6))
                .map(|_| window_of(&mut picks, units))
                .collect();
            let tail: &[u8] = [&b""[..], b"\0end", b"\x01\x05"][picks.below(3)];
            let header = [NO_HEADER, HEADER_OF_A_WINDOW][case % 2];
            let (mut container, starts) = container_of_windows_headed(header, &windows, tail);
            if case % 4 == 1 {
                let header_at = usize::try_from(starts[picks.below(starts.len())]).unwrap() + 1;
                container[header_at] ^= 1;
            }
            let mut texts = Vec::new();
            for start in &starts {
                for offset in [*start, start + 1, start + 5] {
                    for codepage in CODEPAGES {
                        texts.push(TextAt {
                            offset,
                            codepage: Codepage(codepage),
                        });
                    }
                }
            }
            for (reading, largest_text) in [
                SourceReading::AsTheReference,
                SourceReading::AsTheFormatDefines,
            ]
            .into_iter()
            .flat_map(|reading| {
                [u64::MAX, 1 << 30, 24_580, 12_300, 8_192, 4_096, 100]
                    .map(|largest_text| (reading, largest_text))
            }) {
                let check = |texts: &[TextAt]| {
                    let work = WorkMeter::unlimited();
                    checked_as(reading, &container, texts, largest_text, &work)
                };
                for (text, together) in texts.iter().zip(check(&texts)) {
                    assert_eq!(
                        check(&[*text]),
                        [together],
                        "{text:?} of case {case} within {largest_text}, {reading:?}"
                    );
                }
            }
        }
    }

    fn chunk_of_literals(text: &[u8], declared_beyond_it: i64) -> Vec<u8> {
        let mut tokens = Vec::new();
        for group in text.chunks(8) {
            tokens.push(0);
            tokens.extend_from_slice(group);
        }
        let length = i64::try_from(tokens.len()).unwrap() + 2 - 3 + declared_beyond_it;
        let header = 0xb000 | u16::try_from(length).unwrap();
        [&header.to_le_bytes()[..], &tokens].concat()
    }

    #[test]
    fn a_last_chunk_longer_than_what_its_stream_holds_of_it_leaves_source_unread() {
        let whole_window = vec![b'a'; 4096];
        for (case, container, is_cut) in [
            ("whole", chunk_of_literals(b"Sub A()", 0), false),
            ("a byte short", chunk_of_literals(b"Sub A()", 1), true),
            ("bytes after it", chunk_of_literals(b"Sub A()", -1), false),
            (
                "a second chunk whole",
                [
                    chunk_of_literals(&whole_window, 0),
                    chunk_of_literals(b"End Sub", 0),
                ]
                .concat(),
                false,
            ),
            (
                "a second chunk a byte short",
                [
                    chunk_of_literals(&whole_window, 0),
                    chunk_of_literals(b"End Sub", 1),
                ]
                .concat(),
                true,
            ),
        ] {
            let stream = [&[1u8][..], &container].concat();
            let memory = BoundedMemory::bounded_by(None);
            let work = WorkMeter::unlimited();
            let checking = Checking {
                reading: SourceReading::AsTheReference,
                decoding: Decoding::AsTheReference,
                largest_text: 1 << 30,
                stream_length: stream.as_slice().length(),
                work: &work,
                memory: &memory,
            };
            let text = TextAt {
                offset: 0,
                codepage: Codepage(1252),
            };
            let checked = checking
                .texts_of(&stream.as_slice(), &[text])
                .unwrap()
                .unwrap();
            assert_eq!(
                checked.at(text).unwrap().damage() == SourceDamage::LeavesSourceUnread,
                is_cut,
                "{case}"
            );
        }
    }

    #[test]
    fn a_stream_is_converted_once_however_many_texts_begin_in_it() {
        let windows = vec![b"Sub a()\xe9\x82\xa0 End A".to_vec(); 2_000];
        for reading in [
            SourceReading::AsTheReference,
            SourceReading::AsTheFormatDefines,
        ] {
            let (container, starts) =
                container_of_windows_headed(HEADER_OF_A_WINDOW, &windows, b"");
            let work_of = |begun: usize| {
                let texts: Vec<TextAt> = starts[..begun]
                    .iter()
                    .map(|offset| TextAt {
                        offset: *offset,
                        codepage: Codepage(1258),
                    })
                    .collect();
                let work = WorkMeter::unlimited();
                let checked = checked_as(reading, &container, &texts, 1 << 30, &work);
                if matches!(reading, SourceReading::AsTheFormatDefines) {
                    assert!(checked.iter().all(|check| check.contains("read: false")));
                }
                work.spent()
            };
            let (one, many) = (work_of(1), work_of(1_000));
            assert!(
                many < 3 * one,
                "{reading:?}: {many} units for 1,000 texts, {one} for one"
            );
        }
    }

    #[test]
    fn converting_a_text_is_charged_by_its_bytes_and_stops_when_the_work_runs_out() {
        let windows = vec![vec![0xe0; 16]; 256];
        let (container, _) = container_of_windows(&windows, b"");
        let text = |codepage| TextAt {
            offset: 0,
            codepage: Codepage(codepage),
        };
        let work_of = |codepage| {
            let work = WorkMeter::unlimited();
            checked(&container, &[text(codepage)], 1 << 30, &work);
            work.spent()
        };
        let not_converted = work_of(20127);
        let converted = work_of(1258);
        assert!(
            converted > not_converted + (1 << 20) / 4,
            "{converted} units"
        );

        let memory = BoundedMemory::bounded_by(None);
        let work = WorkMeter::allowing(converted / 4);
        let checking = Checking {
            reading: SourceReading::AsTheReference,
            decoding: Decoding::AsTheReference,
            largest_text: 1 << 30,
            stream_length: container.as_slice().length(),
            work: &work,
            memory: &memory,
        };
        assert!(
            checking
                .texts_of(&container.as_slice(), &[text(1258)])
                .is_err()
        );
        assert!(work.spent() < converted / 2);
    }
}

use std::collections::BTreeMap;

pub const FRAME_BYTES: usize = 32 * 1024;
pub const QUANTUM_WINDOW_BITS: std::ops::RangeInclusive<u32> = 10..=21;
const SHORTEST_MATCH: usize = 3;
const SHORTEST_LONG_MATCH: usize = 5;
pub const LONGEST_MATCH: usize = 259;
const MATCHES_TRIED: usize = 16;
const ENCODER_GROWTH: u32 = 8;
const ENCODER_SHRUNK_ABOVE: u32 = 3800;
const FIRST_SORT_AFTER: u32 = 4;
const SORTS_EVERY: u32 = 50;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuantumStep {
    Literal(u8),
    Match { offset: usize, length: usize },
}

impl QuantumStep {
    #[must_use]
    pub const fn length(self) -> usize {
        match self {
            Self::Literal(_) => 1,
            Self::Match { length, .. } => length,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuantumMatches {
    None,
    WithinTheWindow,
    AcrossWindowEnds,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuantumSettings {
    pub window_bits: u32,
    pub matches: QuantumMatches,
}

#[must_use]
pub fn quantum_steps(contents: &[u8], settings: QuantumSettings) -> Vec<QuantumStep> {
    let window = 1usize << settings.window_bits;
    let mut places: BTreeMap<&[u8], Vec<usize>> = BTreeMap::new();
    let mut steps = Vec::new();
    let mut at = 0usize;
    while at < contents.len() {
        let to_the_frame_end = FRAME_BYTES - at % FRAME_BYTES;
        let to_the_window_end = window - at % window;
        let most = LONGEST_MATCH
            .min(contents.len() - at)
            .min(to_the_frame_end)
            .min(match settings.matches {
                QuantumMatches::None => 0,
                QuantumMatches::WithinTheWindow => to_the_window_end,
                QuantumMatches::AcrossWindowEnds => usize::MAX,
            });
        let step = longest_match(contents, at, most, window, settings.window_bits, &places)
            .unwrap_or(QuantumStep::Literal(contents[at]));
        for passed in at..at + step.length() {
            if let Some(key) = contents.get(passed..passed + SHORTEST_MATCH) {
                places.entry(key).or_default().push(passed);
            }
        }
        steps.push(step);
        at += step.length();
    }
    steps
}

fn longest_match(
    contents: &[u8],
    at: usize,
    most: usize,
    window: usize,
    window_bits: u32,
    places: &BTreeMap<&[u8], Vec<usize>>,
) -> Option<QuantumStep> {
    let key = contents.get(at..at + SHORTEST_MATCH)?;
    let mut best = None;
    for &from in places.get(key)?.iter().rev().take(MATCHES_TRIED) {
        let offset = at - from;
        if offset > window {
            break;
        }
        let length = (0..most)
            .take_while(|&ahead| contents[from + ahead] == contents[at + ahead])
            .count();
        if length >= SHORTEST_MATCH
            && offset <= farthest_offset(length, window_bits)
            && best.is_none_or(|(longest, _)| length > longest)
        {
            best = Some((length, offset));
        }
    }
    best.map(|(length, offset)| QuantumStep::Match { offset, length })
}

#[must_use]
pub fn farthest_offset(length: usize, window_bits: u32) -> usize {
    let slots = position_slots(length, window_bits);
    slot_table(slots, 2)
        .last()
        .map_or(0, |&(base, extra)| base + (1 << extra))
}

fn position_slots(length: usize, window_bits: u32) -> usize {
    let most = match length {
        3 => 24,
        4 => 36,
        _ => 42,
    };
    usize::try_from(window_bits * 2).map_or(most, |slots| slots.min(most))
}

fn slot_table(slots: usize, slots_for_each_width: usize) -> Vec<(usize, u32)> {
    let mut table = Vec::new();
    let mut base = 0usize;
    for slot in 0..slots {
        let extra = u32::try_from(slot.saturating_sub(2) / slots_for_each_width).unwrap_or(0);
        table.push((base, extra));
        base += 1 << extra;
    }
    table
}

#[must_use]
pub fn quantum_decoded(steps: &[QuantumStep]) -> Vec<u8> {
    let mut decoded = Vec::new();
    for step in steps {
        match *step {
            QuantumStep::Literal(byte) => decoded.push(byte),
            QuantumStep::Match { offset, length } => {
                for _ in 0..length {
                    let byte = decoded
                        .len()
                        .checked_sub(offset)
                        .map_or(0, |from| decoded[from]);
                    decoded.push(byte);
                }
            }
        }
    }
    decoded
}

#[must_use]
pub fn quantum_frames(steps: &[QuantumStep], window_bits: u32) -> Option<Vec<Vec<u8>>> {
    if !QUANTUM_WINDOW_BITS.contains(&window_bits) {
        return None;
    }
    let mut coders = Coders::for_a_window_of(window_bits);
    let mut frames = Vec::new();
    let mut frame = FrameWriter::new();
    let mut in_the_frame = 0usize;
    for step in steps {
        coders.write(*step, &mut frame)?;
        in_the_frame += step.length();
        if in_the_frame >= FRAME_BYTES {
            frames.push(std::mem::replace(&mut frame, FrameWriter::new()).finished());
            in_the_frame -= FRAME_BYTES;
        }
    }
    if in_the_frame > 0 {
        frames.push(frame.finished());
    }
    Some(frames)
}

struct Coders {
    selector: Coder,
    literals: [Coder; 4],
    positions_of_three: Coder,
    positions_of_four: Coder,
    positions: Coder,
    lengths: Coder,
    position_table: Vec<(usize, u32)>,
    length_table: Vec<(usize, u32)>,
}

impl Coders {
    fn for_a_window_of(window_bits: u32) -> Self {
        let mut length_table = slot_table(26, 4);
        length_table.push((254, 0));
        Self {
            selector: Coder::new(7),
            literals: std::array::from_fn(|_| Coder::new(64)),
            positions_of_three: Coder::new(position_slots(3, window_bits)),
            positions_of_four: Coder::new(position_slots(4, window_bits)),
            positions: Coder::new(position_slots(SHORTEST_LONG_MATCH, window_bits)),
            lengths: Coder::new(27),
            position_table: slot_table(42, 2),
            length_table,
        }
    }

    fn write(&mut self, step: QuantumStep, frame: &mut FrameWriter) -> Option<()> {
        match step {
            QuantumStep::Literal(byte) => {
                let quarter = usize::from(byte / 64);
                self.selector.write(quarter, frame)?;
                self.literals[quarter].write(usize::from(byte % 64), frame)
            }
            QuantumStep::Match { offset, length } => {
                let wanted = offset.checked_sub(1)?;
                match length {
                    3 => {
                        self.selector.write(4, frame)?;
                        write_slot(
                            &mut self.positions_of_three,
                            &self.position_table,
                            wanted,
                            frame,
                        )
                    }
                    4 => {
                        self.selector.write(5, frame)?;
                        write_slot(
                            &mut self.positions_of_four,
                            &self.position_table,
                            wanted,
                            frame,
                        )
                    }
                    _ => {
                        let beyond = length.checked_sub(SHORTEST_LONG_MATCH)?;
                        self.selector.write(6, frame)?;
                        write_slot(&mut self.lengths, &self.length_table, beyond, frame)?;
                        write_slot(&mut self.positions, &self.position_table, wanted, frame)
                    }
                }
            }
        }
    }
}

fn write_slot(
    coder: &mut Coder,
    table: &[(usize, u32)],
    value: usize,
    frame: &mut FrameWriter,
) -> Option<()> {
    let slot = table.partition_point(|&(base, _)| base <= value) - 1;
    let (base, extra) = table[slot];
    if value - base >= 1 << extra {
        return None;
    }
    coder.write(slot, frame)?;
    frame.raw(value - base, extra);
    Some(())
}

struct Coder {
    ranked: Vec<(usize, u32)>,
    shrinks: u32,
    next_sort: u32,
}

impl Coder {
    fn new(symbols: usize) -> Self {
        Self {
            ranked: (0..symbols).map(|symbol| (symbol, 1)).collect(),
            shrinks: 0,
            next_sort: FIRST_SORT_AFTER,
        }
    }

    fn write(&mut self, symbol: usize, frame: &mut FrameWriter) -> Option<()> {
        let place = self.ranked.iter().position(|&(held, _)| held == symbol)?;
        let below = self.frequency_of(place + 1..self.ranked.len());
        let total = self.frequency_of(0..self.ranked.len());
        frame.narrow(below, below + self.ranked[place].1, total);
        self.ranked[place].1 += ENCODER_GROWTH;
        if total + ENCODER_GROWTH > ENCODER_SHRUNK_ABOVE {
            self.shrink();
        }
        Some(())
    }

    fn frequency_of(&self, places: std::ops::Range<usize>) -> u32 {
        self.ranked[places]
            .iter()
            .map(|&(_, frequency)| frequency)
            .sum()
    }

    fn shrink(&mut self) {
        self.shrinks += 1;
        if self.shrinks == self.next_sort {
            self.next_sort += SORTS_EVERY;
            for (_, frequency) in &mut self.ranked {
                *frequency = frequency.div_ceil(2);
            }
            for place in 0..self.ranked.len() {
                for later in place + 1..self.ranked.len() {
                    if self.ranked[place].1 < self.ranked[later].1 {
                        self.ranked.swap(place, later);
                    }
                }
            }
            return;
        }
        let mut before = 0;
        let mut after = 0;
        for (_, frequency) in self.ranked.iter_mut().rev() {
            before += *frequency;
            let halved = (before / 2).max(after + 1);
            *frequency = halved - after;
            after = halved;
        }
    }
}

struct FrameWriter {
    low: u32,
    high: u32,
    straddled: usize,
    coded: Vec<bool>,
    raw: Vec<(usize, Vec<bool>)>,
}

impl FrameWriter {
    const fn new() -> Self {
        Self {
            low: 0,
            high: 0xffff,
            straddled: 0,
            coded: Vec::new(),
            raw: Vec::new(),
        }
    }

    fn narrow(&mut self, below: u32, up_to: u32, total: u32) {
        let range = self.high - self.low + 1;
        self.high = self.low + up_to * range / total - 1;
        self.low += below * range / total;
        loop {
            if self.high < 0x8000 || self.low >= 0x8000 {
                self.settle(self.low >= 0x8000);
            } else if self.low >= 0x4000 && self.high < 0xc000 {
                self.straddled += 1;
                self.low -= 0x4000;
                self.high -= 0x4000;
            } else {
                return;
            }
            self.low = (self.low & 0x7fff) << 1;
            self.high = ((self.high & 0x7fff) << 1) | 1;
        }
    }

    fn settle(&mut self, bit: bool) {
        self.coded.push(bit);
        self.coded.extend(std::iter::repeat_n(
            !bit,
            std::mem::take(&mut self.straddled),
        ));
    }

    fn raw(&mut self, value: usize, bits: u32) {
        if bits > 0 {
            let read_after = self.coded.len() + self.straddled + 16;
            self.raw.push((
                read_after,
                (0..bits).rev().map(|bit| value >> bit & 1 == 1).collect(),
            ));
        }
    }

    fn finished(mut self) -> Vec<u8> {
        let read = self.coded.len() + self.straddled + 16;
        self.straddled += 1;
        self.settle(self.low >= 0x4000);
        self.coded.resize(read, false);
        let mut bits = Vec::new();
        let mut taken = 0usize;
        for (at, raw) in &self.raw {
            bits.extend_from_slice(&self.coded[taken..*at]);
            bits.extend_from_slice(raw);
            taken = *at;
        }
        bits.extend_from_slice(&self.coded[taken..]);
        bits.chunks(8)
            .map(|byte| {
                byte.iter().enumerate().fold(0u8, |held, (place, bit)| {
                    held | u8::from(*bit) << (7 - place)
                })
            })
            .collect()
    }
}

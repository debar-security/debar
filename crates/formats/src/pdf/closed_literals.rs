use crate::pdf::searchable::Searchable;

const BLOCKS_AN_OBJECT_IS_CUT_INTO: u64 = 4096;
const SMALLEST_BLOCK_BYTES: u64 = 4096;

pub struct ClosedLiterals {
    from: u64,
    end: u64,
    block_bytes: u64,
    blocks: Vec<Block>,
    read_last: Option<BlockRead>,
}

#[derive(Clone, Copy, Default)]
struct Block {
    closes_unopened: u64,
    opens_unclosed: u64,
    closes_left_after: u64,
}

struct BlockRead {
    number: u64,
    closed_after: Vec<bool>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Parenthesis {
    None,
    Opens,
    Closes,
}

fn parenthesis(byte: u8, escaped: &mut bool) -> Parenthesis {
    if std::mem::take(escaped) {
        return Parenthesis::None;
    }
    match byte {
        b'\\' => {
            *escaped = true;
            Parenthesis::None
        }
        b'(' => Parenthesis::Opens,
        b')' => Parenthesis::Closes,
        _ => Parenthesis::None,
    }
}

fn bytes_of<'h, T: Searchable + ?Sized>(
    text: &T,
    from: u64,
    length: u64,
    held: &'h mut Vec<u8>,
) -> &'h [u8] {
    held.clear();
    text.copy(from, length, held);
    text.count_bytes_examined(length);
    held
}

impl ClosedLiterals {
    pub fn between<T: Searchable + ?Sized>(text: &T, from: u64, end: u64) -> Self {
        let block_bytes = end
            .saturating_sub(from)
            .div_ceil(BLOCKS_AN_OBJECT_IS_CUT_INTO)
            .max(SMALLEST_BLOCK_BYTES);
        let mut blocks = Vec::new();
        let mut escaped = false;
        let mut held = Vec::new();
        let mut at = from;
        while at < end {
            let mut block = Block::default();
            for byte in bytes_of(text, at, block_bytes.min(end.saturating_sub(at)), &mut held) {
                match parenthesis(*byte, &mut escaped) {
                    Parenthesis::None => {}
                    Parenthesis::Opens => {
                        block.opens_unclosed = block.opens_unclosed.saturating_add(1);
                    }
                    Parenthesis::Closes if block.opens_unclosed > 0 => {
                        block.opens_unclosed = block.opens_unclosed.saturating_sub(1);
                    }
                    Parenthesis::Closes => {
                        block.closes_unopened = block.closes_unopened.saturating_add(1);
                    }
                }
            }
            at = at.saturating_add(block_bytes);
            blocks.push(block);
        }
        let mut closes_left = 0u64;
        for block in blocks.iter_mut().rev() {
            block.closes_left_after = closes_left;
            closes_left = closes_left
                .saturating_sub(block.opens_unclosed)
                .saturating_add(block.closes_unopened);
        }
        Self {
            from,
            end,
            block_bytes,
            blocks,
            read_last: None,
        }
    }

    pub fn closes_after<T: Searchable + ?Sized>(&mut self, text: &T, open: u64) -> bool {
        self.closed_after(text, open).unwrap_or(false)
    }

    fn closed_after<T: Searchable + ?Sized>(&mut self, text: &T, open: u64) -> Option<bool> {
        let within = open.checked_sub(self.from)?;
        let number = within.checked_div(self.block_bytes)?;
        let read = match self.read_last.take() {
            Some(read) if read.number == number => read,
            _ => self.block_read(text, number)?,
        };
        let within_the_block = within.checked_sub(number.checked_mul(self.block_bytes)?)?;
        let closed = read
            .closed_after
            .get(usize::try_from(within_the_block).ok()?)
            .copied();
        self.read_last = Some(read);
        closed
    }

    fn block_read<T: Searchable + ?Sized>(&self, text: &T, number: u64) -> Option<BlockRead> {
        let block = self.blocks.get(usize::try_from(number).ok()?)?;
        let start = self
            .from
            .checked_add(number.checked_mul(self.block_bytes)?)?;
        let mut escaped = false;
        let length = self.block_bytes.min(self.end.checked_sub(start)?);
        let mut held = Vec::new();
        let parentheses: Vec<Parenthesis> = bytes_of(text, start, length, &mut held)
            .iter()
            .map(|byte| parenthesis(*byte, &mut escaped))
            .collect();
        let mut closes_left = block.closes_left_after;
        let mut closed_after: Vec<bool> = parentheses
            .iter()
            .rev()
            .map(|parenthesis| {
                let closed = closes_left > 0;
                match parenthesis {
                    Parenthesis::None => {}
                    Parenthesis::Opens => closes_left = closes_left.saturating_sub(1),
                    Parenthesis::Closes => closes_left = closes_left.saturating_add(1),
                }
                closed
            })
            .collect();
        closed_after.reverse();
        Some(BlockRead {
            number,
            closed_after,
        })
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::arithmetic_side_effects)]

    use super::ClosedLiterals;
    use crate::pdf::searchable::Searchable;

    fn closes(text: &[u8], open: usize) -> bool {
        let mut depth = 1u64;
        let mut at = open + 1;
        while let Some(byte) = text.get(at) {
            match byte {
                b'\\' => at += 1,
                b'(' => depth += 1,
                b')' => depth -= 1,
                _ => {}
            }
            if depth == 0 {
                return true;
            }
            at += 1;
        }
        false
    }

    #[test]
    fn each_open_is_closed_exactly_when_reading_on_from_it_finds_its_close() {
        let mut state = 1u32;
        for (length, closing) in [(3_000, 3), (20_000, 4), (20_000, 5), (50_000, 4)] {
            let text: Vec<u8> = (0..length)
                .map(|_| {
                    state = state.wrapping_mul(1_103_515_245).wrapping_add(12_345);
                    match state >> 28 {
                        0..4 => b'(',
                        drawn if drawn < 4 + closing => b')',
                        9..12 => b'\\',
                        _ => b'x',
                    }
                })
                .collect();
            let mut literals =
                ClosedLiterals::between(text.as_slice(), 0, text.as_slice().length());
            for open in (0..text.len())
                .filter(|at| text.get(*at) == Some(&b'('))
                .step_by(7)
            {
                assert_eq!(
                    literals.closes_after(text.as_slice(), u64::try_from(open).unwrap_or(0)),
                    closes(&text, open),
                    "at {open} of {length}"
                );
            }
        }
    }

    #[test]
    fn an_object_of_any_length_is_cut_into_a_bounded_number_of_blocks() {
        for length in [1usize, 16 * 1024 * 1024, 40 * 1024 * 1024 + 1] {
            let text = vec![b'x'; length];
            let literals = ClosedLiterals::between(text.as_slice(), 0, text.as_slice().length());
            assert!(
                (1..=4096).contains(&literals.blocks.len()),
                "{} blocks for {length} bytes",
                literals.blocks.len()
            );
        }
    }
}

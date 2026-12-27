use crate::lha::bit_input::BitInput;
use crate::lha::recency_list::RecencyList;
use crate::lha::sliding_output::SlidingOutput;
use crate::lha::stopped::Stopped;

pub const WINDOW_BITS: u32 = 14;
pub const UNITS_FOR_A_COMMAND: u64 = 16;
const TREE_BITS: u32 = 5;
const RUN_WITH_NO_COPY_BEHIND_IT: usize = 216;
const LITERAL_CLASSES: [(usize, u32); 6] = [(0, 4), (16, 4), (32, 5), (64, 6), (128, 6), (192, 6)];
const TREES: [&[u8]; 32] = [
    b"((((ab)c)d)(ef))",
    b"(((ab)(cf))(de))",
    b"(((ab)c)(d(ef)))",
    b"((a(bc))(d(ef)))",
    b"((a(bd))(c(ef)))",
    b"((a(b(ef)))(cd))",
    b"((ab)((cd)(ef)))",
    b"((ab)((c(ef))d))",
    b"((ab)(c(d(ef))))",
    b"(a(((bf)c)(de)))",
    b"(a(((b(ef))c)d))",
    b"(a(((bc)d)(ef)))",
    b"(a((b(cf))(de)))",
    b"(a((bc)(d(ef))))",
    b"(a((b(d(ef)))c))",
    b"(a(b((cd)(ef))))",
    b"(a(b(c(d(ef)))))",
    b"(((de)c)(de))",
    b"((a(be))(cd))",
    b"((ab)(c(de)))",
    b"(a(((be)c)d))",
    b"(a((bc)(de)))",
    b"(a((b(de))c))",
    b"(a(b(c(de))))",
    b"(((ab)c)d)",
    b"((a(bd))c)",
    b"((ab)(cd))",
    b"(a((bd)c))",
    b"(a(b(cd)))",
    b"(a(bc))",
    b"(ab)",
    b"a",
];

pub fn decode(input: &mut BitInput<'_>, output: &mut SlidingOutput<'_>) -> Result<(), Stopped> {
    let size = output.left();
    let mut recent = RecencyList::before_the_first_byte();
    let tree = TREES
        .get(input.number(TREE_BITS)?)
        .copied()
        .unwrap_or_default();
    while !output.is_whole() {
        output.one_more_command()?;
        if input.bit()? {
            let run = run_length(input)?;
            for _ in 0..run {
                if output.is_whole() {
                    return Ok(());
                }
                output.one_more_command()?;
                let (first, bits) = literal_class(tree, input)?;
                let byte = recent.at(first.saturating_add(input.number(bits)?));
                output.put(byte)?;
                recent.moved_to_the_front(byte);
            }
            if run == RUN_WITH_NO_COPY_BEHIND_IT {
                continue;
            }
        }
        if output.is_whole() {
            return Ok(());
        }
        let produced = usize::try_from(size.saturating_sub(output.left())).unwrap_or(usize::MAX);
        let copy = Copy::read(produced, input)?;
        if copy.distance > produced {
            return Err(Stopped::AtDamage);
        }
        for _ in 0..copy.length {
            if output.is_whole() {
                break;
            }
            let byte = output.byte_back(copy.distance);
            output.put(byte)?;
            recent.moved_to_the_front(byte);
        }
    }
    Ok(())
}

fn literal_class(tree: &[u8], input: &mut BitInput<'_>) -> Result<(usize, u32), Stopped> {
    let mut at = 0usize;
    loop {
        match tree.get(at) {
            Some(b'(') => {
                at = at.saturating_add(1);
                if input.bit()? {
                    at = past_a_branch(tree, at);
                }
            }
            Some(class @ b'a'..=b'f') => {
                return LITERAL_CLASSES
                    .get(usize::from(class.saturating_sub(b'a')))
                    .copied()
                    .ok_or(Stopped::AtDamage);
            }
            _ => return Err(Stopped::AtDamage),
        }
    }
}

fn past_a_branch(tree: &[u8], from: usize) -> usize {
    let mut at = from;
    let mut open = 0usize;
    loop {
        match tree.get(at) {
            Some(b'(') => open = open.saturating_add(1),
            Some(b')') => open = open.saturating_sub(1),
            Some(_) => {}
            None => return at,
        }
        at = at.saturating_add(1);
        if open == 0 {
            return at;
        }
    }
}

fn run_length(input: &mut BitInput<'_>) -> Result<usize, Stopped> {
    let (more, first) = match input.number(2)? {
        3 => match input.number(3)? {
            7 => match input.number(4)? {
                14 => (input.number(6)?, 25),
                15 => (input.number(7)?, 89),
                more => (more, 11),
            },
            more => (more, 4),
        },
        more => (more, 1),
    };
    Ok(more.saturating_add(first))
}

struct Copy {
    distance: usize,
    length: usize,
}

struct Reach {
    first: usize,
    bits: u32,
    fewer_bits_below: &'static [(usize, u32)],
}

const OF_TWO_BYTES: [Reach; 2] = [
    Reach {
        first: 0,
        bits: 6,
        fewer_bits_below: &[],
    },
    Reach {
        first: 64,
        bits: 8,
        fewer_bits_below: &[],
    },
];
const NEAREST: Reach = Reach {
    first: 0,
    bits: 6,
    fewer_bits_below: &[],
};
const NEAR: Reach = Reach {
    first: 64,
    bits: 9,
    fewer_bits_below: &[(320, 8)],
};
const FAR: Reach = Reach {
    first: 576,
    bits: 11,
    fewer_bits_below: &[(832, 8), (1088, 9), (1600, 10)],
};
const FARTHER: Reach = Reach {
    first: 2624,
    bits: 13,
    fewer_bits_below: &[(2880, 8), (3136, 9), (3648, 10), (4672, 11), (6720, 12)],
};
const PRODUCED_BEFORE_NEAR: usize = 64;
const PRODUCED_BEFORE_FAR: usize = 576;
const PRODUCED_BEFORE_FARTHER: usize = 2624;

impl Copy {
    fn read(produced: usize, input: &mut BitInput<'_>) -> Result<Self, Stopped> {
        let mut bit_from = |first: usize, before: bool| {
            if produced >= first {
                input.bit()
            } else {
                Ok(before)
            }
        };
        let (reach, two_bytes) = if bit_from(0, false)? {
            if bit_from(PRODUCED_BEFORE_NEAR, true)? {
                if bit_from(PRODUCED_BEFORE_FARTHER, true)? {
                    (&NEAREST, false)
                } else {
                    (&FARTHER, false)
                }
            } else {
                (&NEAR, false)
            }
        } else if bit_from(PRODUCED_BEFORE_FAR, false)? {
            (&FAR, false)
        } else {
            let [near, far] = &OF_TWO_BYTES;
            let reach = if bit_from(PRODUCED_BEFORE_NEAR, false)? {
                far
            } else {
                near
            };
            (reach, true)
        };
        let length = if two_bytes { 2 } else { copy_length(input)? };
        let bits = reach
            .fewer_bits_below
            .iter()
            .find(|(below, _)| produced < *below)
            .map_or(reach.bits, |(_, bits)| *bits);
        Ok(Self {
            distance: reach
                .first
                .saturating_add(input.number(bits)?)
                .saturating_add(1),
            length,
        })
    }
}

fn copy_length(input: &mut BitInput<'_>) -> Result<usize, Stopped> {
    let (more, first) = match input.number(2)? {
        3 => match input.number(3)? {
            5 => (input.number(2)?, 11),
            6 => (input.number(3)?, 15),
            7 => match input.number(6)? {
                62 => (input.number(5)?, 85),
                63 => (input.number(7)?, 117),
                more => (more, 23),
            },
            more => (more, 6),
        },
        more => (more, 3),
    };
    Ok(more.saturating_add(first))
}

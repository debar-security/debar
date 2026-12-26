use crate::model::{ByteSet, MaskedByte};
use crate::pattern_program::{Segment, SegmentElement};

const BYTES_WEIGHED_AT_MOST: usize = 1 << 24;
const BYTE_VALUES: usize = 256;
const BYTES_TOLD_APART_BY: usize = 256;

#[derive(Clone, Copy)]
enum FirstBytes {
    Masked(MaskedByte),
    OneOf(ByteSet),
}

impl FirstBytes {
    fn accept(&self, byte: u8) -> bool {
        match self {
            Self::Masked(masked) => masked.accepts(byte),
            Self::OneOf(set) => set.contains(byte),
        }
    }
}

struct Together {
    segments: Vec<usize>,
    at: usize,
}

pub fn most_matching_at_one_start(segments: &[&Segment]) -> usize {
    let bytes_of: Vec<Vec<Option<FirstBytes>>> =
        segments.iter().map(|segment| bytes_from(segment)).collect();
    let mut most = 0;
    let mut weighed: usize = 0;
    let mut to_part = vec![Together {
        segments: (0..segments.len()).collect(),
        at: 0,
    }];
    while let Some(together) = to_part.pop() {
        if together.segments.len() <= most {
            continue;
        }
        let known_on = together.segments.iter().any(|segment| {
            bytes_of
                .get(*segment)
                .is_some_and(|bytes| bytes.len() > together.at)
        });
        weighed = weighed.saturating_add(together.segments.len().saturating_mul(BYTE_VALUES));
        if !known_on || weighed > BYTES_WEIGHED_AT_MOST {
            most = together.segments.len();
            continue;
        }
        let mut with_each_byte: Vec<Vec<usize>> = (0..=u8::MAX)
            .map(|byte| {
                together
                    .segments
                    .iter()
                    .copied()
                    .filter(|segment| {
                        bytes_of
                            .get(*segment)
                            .and_then(|bytes| bytes.get(together.at))
                            .and_then(Option::as_ref)
                            .is_none_or(|bytes| bytes.accept(byte))
                    })
                    .collect()
            })
            .collect();
        with_each_byte.sort_unstable_by(|one, other| {
            one.len().cmp(&other.len()).then_with(|| one.cmp(other))
        });
        with_each_byte.dedup();
        to_part.extend(with_each_byte.into_iter().map(|segments| Together {
            segments,
            at: together.at.saturating_add(1),
        }));
    }
    most
}

fn bytes_from(segment: &Segment) -> Vec<Option<FirstBytes>> {
    let mut bytes = Vec::new();
    for placed in segment.placed_elements() {
        if placed.nearest != placed.farthest {
            break;
        }
        let Ok(at) = usize::try_from(placed.nearest) else {
            break;
        };
        if at >= BYTES_TOLD_APART_BY {
            break;
        }
        bytes.resize(at, None);
        bytes.push(match placed.element {
            SegmentElement::Byte(byte) => Some(FirstBytes::Masked(byte)),
            SegmentElement::OneOf(set) => Some(FirstBytes::OneOf(*set)),
            SegmentElement::Other => None,
        });
    }
    bytes
}

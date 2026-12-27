use std::cmp::Reverse;
use std::collections::BinaryHeap;

pub(crate) fn code_lengths(symbols: &[u16], alphabet: usize, longest: u32) -> Vec<u32> {
    let mut frequencies = vec![1u64; alphabet];
    for symbol in symbols {
        if let Some(frequency) = frequencies.get_mut(usize::from(*symbol)) {
            *frequency = frequency.wrapping_add(1);
        }
    }
    loop {
        let lengths = huffman_lengths(&frequencies);
        if lengths.iter().all(|length| *length <= longest) {
            return lengths;
        }
        for frequency in &mut frequencies {
            *frequency = (*frequency / 2).wrapping_add(1);
        }
    }
}

pub(crate) fn huffman_lengths(frequencies: &[u64]) -> Vec<u32> {
    let mut parents: Vec<Option<usize>> = vec![None; frequencies.len()];
    let mut heap: BinaryHeap<Reverse<(u64, usize)>> = frequencies
        .iter()
        .enumerate()
        .map(|(node, frequency)| Reverse((*frequency, node)))
        .collect();
    while let (Some(Reverse((first_weight, first))), Some(Reverse((second_weight, second)))) =
        (heap.pop(), heap.pop())
    {
        let joined = parents.len();
        parents.push(None);
        for child in [first, second] {
            if let Some(parent) = parents.get_mut(child) {
                *parent = Some(joined);
            }
        }
        heap.push(Reverse((first_weight.wrapping_add(second_weight), joined)));
    }
    (0..frequencies.len())
        .map(|leaf| {
            let mut depth = 0u32;
            let mut node = leaf;
            while let Some(Some(parent)) = parents.get(node) {
                depth = depth.wrapping_add(1);
                node = *parent;
            }
            depth
        })
        .collect()
}

pub(crate) fn canonical_codes(lengths: &[u32], longest: u32) -> Vec<(u64, u32)> {
    let mut codes = vec![(0u64, 0u32); lengths.len()];
    let mut next = 0u64;
    for wanted in 1..=longest {
        for (symbol, length) in lengths.iter().enumerate() {
            if *length == wanted
                && let Some(code) = codes.get_mut(symbol)
            {
                *code = (next, wanted);
                next = next.wrapping_add(1);
            }
        }
        next = next.wrapping_shl(1);
    }
    codes
}

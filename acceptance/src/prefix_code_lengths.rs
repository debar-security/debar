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

pub(crate) fn sparse_code_lengths(
    symbols: &[u16],
    alphabet: usize,
    longest: u32,
    empty_allowed: bool,
) -> Vec<u32> {
    let mut frequencies = vec![0u64; alphabet];
    for symbol in symbols {
        if let Some(frequency) = frequencies.get_mut(usize::from(*symbol)) {
            *frequency = frequency.wrapping_add(1);
        }
    }
    let used = frequencies
        .iter()
        .filter(|frequency| **frequency > 0)
        .count();
    if used == 0 && empty_allowed {
        return vec![0; alphabet];
    }
    for frequency in frequencies.iter_mut().take(2) {
        if used < 2 && *frequency == 0 {
            *frequency = 1;
        }
    }
    loop {
        let lengths = used_huffman_lengths(&frequencies);
        if lengths.iter().all(|length| *length <= longest) {
            return lengths;
        }
        for frequency in &mut frequencies {
            if *frequency > 0 {
                *frequency = (*frequency / 2).wrapping_add(1);
            }
        }
    }
}

fn used_huffman_lengths(frequencies: &[u64]) -> Vec<u32> {
    let used: Vec<usize> = (0..frequencies.len())
        .filter(|symbol| {
            frequencies
                .get(*symbol)
                .is_some_and(|frequency| *frequency > 0)
        })
        .collect();
    let used_frequencies: Vec<u64> = used
        .iter()
        .map(|symbol| frequencies.get(*symbol).copied().unwrap_or(0))
        .collect();
    let mut lengths = vec![0u32; frequencies.len()];
    for (symbol, length) in used.iter().zip(huffman_lengths(&used_frequencies)) {
        if let Some(slot) = lengths.get_mut(*symbol) {
            *slot = length;
        }
    }
    lengths
}

fn huffman_lengths(frequencies: &[u64]) -> Vec<u32> {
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

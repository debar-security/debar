use std::collections::BTreeSet;

use crate::executable_layout::version_information::AddressMap;

#[derive(Debug, Clone, Copy)]
pub struct MappedSection {
    pub virtual_address: u32,
    pub start: u32,
    pub length: u32,
}

pub struct AddressIndex {
    headers_end: u32,
    object_length: u64,
    stretches: Vec<Stretch>,
}

#[derive(Debug, Clone, Copy)]
struct Stretch {
    first_address: u64,
    end_address: u64,
    section: MappedSection,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Boundary {
    Ends,
    Starts,
}

impl AddressIndex {
    pub fn of(headers_end: u32, sections: &[MappedSection], object_length: u64) -> Self {
        let mut boundaries: Vec<(u64, Boundary, usize)> = Vec::new();
        for (index, section) in sections.iter().enumerate() {
            if section.length == 0 {
                continue;
            }
            let first = u64::from(section.virtual_address);
            boundaries.push((first, Boundary::Starts, index));
            boundaries.push((
                first.saturating_add(u64::from(section.length)),
                Boundary::Ends,
                index,
            ));
        }
        boundaries.sort_unstable();
        let mut covering: BTreeSet<usize> = BTreeSet::new();
        let mut stretches: Vec<Stretch> = Vec::new();
        let mut boundary = boundaries.iter().peekable();
        while let Some(&&(address, _, _)) = boundary.peek() {
            while let Some(&&(at, kind, index)) = boundary.peek() {
                if at != address {
                    break;
                }
                match kind {
                    Boundary::Starts => covering.insert(index),
                    Boundary::Ends => covering.remove(&index),
                };
                boundary.next();
            }
            let (Some(&&(next_address, _, _)), Some(&last)) = (boundary.peek(), covering.last())
            else {
                continue;
            };
            if let Some(&section) = sections.get(last) {
                stretches.push(Stretch {
                    first_address: address,
                    end_address: next_address,
                    section,
                });
            }
        }
        Self {
            headers_end,
            object_length,
            stretches,
        }
    }
}

impl AddressMap for AddressIndex {
    fn file_offset(&self, address: u32) -> Option<u32> {
        if address < self.headers_end {
            return (u64::from(address) < self.object_length).then_some(address);
        }
        let wanted = u64::from(address);
        let after = self
            .stretches
            .partition_point(|stretch| stretch.first_address <= wanted);
        let stretch = self.stretches.get(after.checked_sub(1)?)?;
        (wanted < stretch.end_address).then(|| {
            address
                .wrapping_sub(stretch.section.virtual_address)
                .wrapping_add(stretch.section.start)
        })
    }
}

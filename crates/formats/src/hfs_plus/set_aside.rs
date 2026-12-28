use debar_platform::input::{InputError, ObjectBytes as _};

use crate::hfs_plus::volume::{HEADER_AT, HEADER_BYTES, SPARE_HEADER_FROM_THE_END, Volume};
use crate::module::ObjectWindow;
use crate::object::Object;
use crate::repeated_byte::{FEWEST_BYTES_OF_PADDING, first_run_before_another_value};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BytesKept {
    pub whole: ObjectWindow,
    pub behind_its_zeros: Option<ObjectWindow>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BytesOfNothing {
    Zeros,
    OneByteRepeated,
    Kept(BytesKept),
}

const CUTS_OF_THE_TAIL: usize = 7;
const PIECES_SET_ASIDE: usize = 10;
const THE_PIECE_BEHIND_THE_HEADER: usize = 1;

#[derive(Debug, Clone, Copy)]
pub struct BytesSetAside {
    left: [ObjectWindow; PIECES_SET_ASIDE],
    next: usize,
    header_leaves_the_block_behind_it_to_a_file: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FoundSetAside {
    pub bytes: BytesOfNothing,
    pub a_file_may_hold_them: bool,
}

impl BytesSetAside {
    pub fn of(object: &Object<'_>, volume: &Volume) -> Result<Self, InputError> {
        let [header, spare_header] = headers_read(object, volume)?;
        let block_size = u64::from(volume.block_size);
        let volume_ends_at = volume.length();
        let header_ends_at = header.map_or(HEADER_AT, |header| header.end());
        let [older_spare_at, spare_at] = volume.places_of_a_spare_header(object);
        let last_blocks_start_at = volume
            .block_holding(older_spare_at)
            .saturating_mul(block_size)
            .max(header_ends_at);
        let older_spare_header = header_read_at(object, volume, older_spare_at)?;
        let ends_of = |header: Option<ObjectWindow>| {
            header.map_or([last_blocks_start_at; 2], |header| {
                [header.offset, header.end()]
            })
        };
        let [spare_starts_at, spare_ends_at] = ends_of(spare_header);
        let [older_starts_at, older_ends_at] = ends_of(older_spare_header);
        let mut cuts: [u64; CUTS_OF_THE_TAIL] = [
            last_blocks_start_at,
            older_starts_at,
            older_ends_at,
            volume_ends_at,
            spare_starts_at,
            spare_ends_at,
            object.length(),
        ]
        .map(|cut| cut.max(last_blocks_start_at));
        cuts.sort_unstable();
        let between = |from: u64, to: u64| {
            let from = from.min(object.length());
            ObjectWindow {
                offset: from,
                length: to.min(object.length()).saturating_sub(from),
            }
        };
        let mut left = [between(0, 0); PIECES_SET_ASIDE];
        let ahead_of_the_tail = [
            between(0, HEADER_AT),
            between(
                header_ends_at,
                header_ends_at
                    .saturating_add(1)
                    .next_multiple_of(block_size)
                    .min(last_blocks_start_at),
            ),
        ];
        let is_the_spare_header =
            |from: u64, to: u64| spare_starts_at <= from && to <= spare_ends_at;
        let is_in_a_header = |at: u64| {
            [spare_header, older_spare_header]
                .into_iter()
                .flatten()
                .any(|header| header.offset <= at && at < header.end())
        };
        let without_a_header = |at: u64| {
            let piece_starts_at = cuts.iter().copied().filter(|cut| *cut <= at).max();
            match piece_starts_at {
                Some(from)
                    if !is_in_a_header(at) && !opens_at_its_end(object, between(from, at))? =>
                {
                    Ok(between(at, at.saturating_add(SPARE_HEADER_FROM_THE_END)))
                }
                _ => Ok::<_, InputError>(between(0, 0)),
            }
        };
        let in_place_of_a_header = [
            without_a_header(older_spare_at)?,
            if spare_at == older_spare_at {
                between(0, 0)
            } else {
                without_a_header(spare_at)?
            },
        ];
        let in_the_tail = cuts.windows(2).filter_map(|cut| match cut {
            [from, to] if !is_the_spare_header(*from, *to) => Some(between(*from, *to)),
            _ => None,
        });
        for (place, window) in left.iter_mut().zip(
            ahead_of_the_tail
                .into_iter()
                .chain(in_the_tail)
                .chain(in_place_of_a_header),
        ) {
            *place = window;
        }
        Ok(Self {
            left,
            next: 0,
            header_leaves_the_block_behind_it_to_a_file: header_ends_at.is_multiple_of(block_size),
        })
    }

    pub fn next(&mut self, object: &Object<'_>) -> Result<Option<FoundSetAside>, InputError> {
        while let Some(window) = self.left.get(self.next).copied() {
            let is_behind_the_header = self.next == THE_PIECE_BEHIND_THE_HEADER;
            self.next = self.next.saturating_add(1);
            let bytes = bytes_of_nothing_in(object, window)?;
            if bytes != BytesOfNothing::Zeros {
                return Ok(Some(FoundSetAside {
                    bytes,
                    a_file_may_hold_them: is_behind_the_header
                        && self.header_leaves_the_block_behind_it_to_a_file,
                }));
            }
        }
        Ok(None)
    }
}

pub fn headers_read(
    object: &Object<'_>,
    volume: &Volume,
) -> Result<[Option<ObjectWindow>; 2], InputError> {
    let [_, spare_at] = volume.places_of_a_spare_header(object);
    Ok([
        header_read_at(object, volume, HEADER_AT)?,
        header_read_at(object, volume, spare_at)?,
    ])
}

fn header_read_at(
    object: &Object<'_>,
    volume: &Volume,
    at: u64,
) -> Result<Option<ObjectWindow>, InputError> {
    let is_read = Volume::at(object, at)?.is_some_and(|read| read.is_laid_out_as(volume));
    Ok(is_read.then(|| ObjectWindow {
        offset: at,
        length: u64::try_from(HEADER_BYTES).unwrap_or(0),
    }))
}

pub fn a_header_describes_another_volume(
    object: &Object<'_>,
    volume: &Volume,
) -> Result<bool, InputError> {
    for at in volume.places_of_a_spare_header(object) {
        if Volume::at(object, at)?.is_some_and(|read| !read.is_laid_out_as(volume)) {
            return Ok(true);
        }
    }
    Ok(false)
}

pub struct BytesLookedAt {
    zeros: ObjectWindow,
}

impl BytesLookedAt {
    pub const fn none() -> Self {
        Self {
            zeros: ObjectWindow {
                offset: 0,
                length: 0,
            },
        }
    }

    pub fn found_in(
        &mut self,
        object: &Object<'_>,
        window: ObjectWindow,
    ) -> Result<BytesOfNothing, InputError> {
        let is_known = self.zeros.offset <= window.offset && window.end() <= self.zeros.end();
        if is_known {
            return Ok(BytesOfNothing::Zeros);
        }
        let found = bytes_of_nothing_in(object, window)?;
        if found == BytesOfNothing::Zeros {
            self.zeros = window;
        }
        Ok(found)
    }
}

fn opens_at_its_end(object: &Object<'_>, window: ObjectWindow) -> Result<bool, InputError> {
    if window.length < FEWEST_BYTES_OF_PADDING {
        return Ok(window.length == 0);
    }
    let mut first = [0u8; 1];
    object.read_at(window.offset, &mut first)?;
    Ok(first == [0] && first_run_before_another_value(object, window)?.is_none())
}

fn bytes_of_nothing_in(
    object: &Object<'_>,
    window: ObjectWindow,
) -> Result<BytesOfNothing, InputError> {
    if window.length == 0 {
        return Ok(BytesOfNothing::Zeros);
    }
    let Some(run) = first_run_before_another_value(object, window)? else {
        let mut first = [0u8; 1];
        object.read_at(window.offset, &mut first)?;
        return Ok(if first == [0] {
            BytesOfNothing::Zeros
        } else {
            BytesOfNothing::OneByteRepeated
        });
    };
    let is_behind_zeros =
        run.value == 0 && run.ends_at.saturating_sub(window.offset) >= FEWEST_BYTES_OF_PADDING;
    Ok(BytesOfNothing::Kept(BytesKept {
        whole: window,
        behind_its_zeros: is_behind_zeros.then(|| ObjectWindow {
            offset: run.ends_at,
            length: window.end().saturating_sub(run.ends_at),
        }),
    }))
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects
    )]

    use super::*;
    use debar_matching::WorkMeter;

    const SECTOR: usize = 512;

    fn volume_of_blocks(block_size: u32, bytes: usize) -> Vec<u8> {
        let mut header = [0u8; HEADER_BYTES];
        header[..4].copy_from_slice(b"H+\0\x04");
        header[40..44].copy_from_slice(&block_size.to_be_bytes());
        let blocks = u32::try_from(bytes).unwrap() / block_size;
        header[44..48].copy_from_slice(&blocks.to_be_bytes());
        let mut volume = vec![0u8; bytes];
        for at in [1024, bytes - 1024] {
            volume[at..at + HEADER_BYTES].copy_from_slice(&header);
        }
        volume
    }

    fn set_aside_in(volume: &[u8]) -> Vec<FoundSetAside> {
        let object = Object::held(volume.to_vec(), WorkMeter::unlimited());
        let read = Volume::at(&object, HEADER_AT).unwrap().unwrap();
        let mut pieces = BytesSetAside::of(&object, &read).unwrap();
        std::iter::from_fn(|| pieces.next(&object).unwrap()).collect()
    }

    #[test]
    fn a_file_may_hold_the_block_behind_a_header_that_fills_its_own() {
        for (block_size, a_file_may_hold_them) in [(512, true), (1024, false), (4096, false)] {
            let mut volume = volume_of_blocks(block_size, 32 * SECTOR);
            assert_eq!(set_aside_in(&volume), []);
            volume[1536..1540].copy_from_slice(b"abcd");
            let found = set_aside_in(&volume);
            assert_eq!(found.len(), 1);
            assert_eq!(found[0].a_file_may_hold_them, a_file_may_hold_them);
        }
    }
}

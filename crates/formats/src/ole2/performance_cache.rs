use std::collections::VecDeque;

use debar_platform::input::{InputError, ObjectBytes};

use crate::held_bytes::{BoundedMemory, GrowingRoom};
use crate::ole2::fields_in_order::{ByteOrder, FieldsInOrder};

const CACHE_MARK: [u8; 2] = [0xcc, 0x61];
const HEADER_BYTES: u64 = 34;
const SHORTEST_REFERENCE_BYTES: u16 = 6;
const REFERENCE_KINDS: [u8; 4] = *b"ghcd";
const NO_LENGTH: u16 = 0xffff;
const BYTES_AFTER_THE_LAST_REFERENCE_OF_A_RUN: u64 = 10;
const BETWEEN_RUNS_OF_REFERENCES: [[u8; 20]; 2] = [
    [
        0x00, 0x01, 0x0d, 0x45, 0x2e, 0xe1, 0xe0, 0x8f, 0x10, 0x1a, 0x85, 0x2e, 0x02, 0x60, 0x8c,
        0x4d, 0x0b, 0xb4, 0x00, 0x00,
    ],
    [
        0x00, 0x00, 0xe1, 0x2e, 0x45, 0x0d, 0x8f, 0xe0, 0x1a, 0x10, 0x85, 0x2e, 0x02, 0x60, 0x8c,
        0x4d, 0x0b, 0xb4, 0x00, 0x00,
    ],
];
const END_OF_THE_REFERENCES: [u8; 2] = [0xff, 0xff];
const BYTES_BEFORE_THE_MODULE_COUNT: u64 = 100;
const MOST_MODULES: u16 = 1000;
const LOWEST_CONTROL_CHARACTER_WITHOUT_A_DIGIT: u8 = 10;
const MODULE_HELD_BYTES: u64 = 128;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ModuleAt {
    pub stream_name: String,
    pub offset: u32,
}

impl ModuleAt {
    pub fn name_bytes(&self) -> u64 {
        u64::try_from(self.stream_name.capacity()).unwrap_or(u64::MAX)
    }
}

pub struct ModulesNamed {
    pub modules: VecDeque<ModuleAt>,
    pub held: GrowingRoom,
}

pub enum PerformanceCache {
    Names(ModulesNamed),
    HoldsNoModule,
    Unreadable,
    WithoutMemory,
}

struct ReferencesRead {
    count: u64,
    end: u64,
}

pub fn modules_named_in<S: ObjectBytes>(
    cache: &mut FieldsInOrder<S>,
    names_a_stream: &dyn Fn(&str) -> bool,
    memory: &BoundedMemory,
) -> Result<PerformanceCache, InputError> {
    if cache.length() == 0 {
        return Ok(PerformanceCache::HoldsNoModule);
    }
    if cache.bytes()? != Some(CACHE_MARK) {
        return Ok(PerformanceCache::Unreadable);
    }
    let Some(order) = past_the_references(cache)? else {
        return Ok(PerformanceCache::Unreadable);
    };
    let count = match module_count(cache, order)? {
        Some(0) => return Ok(PerformanceCache::HoldsNoModule),
        Some(count) if count <= MOST_MODULES => count,
        Some(_) | None => return Ok(PerformanceCache::Unreadable),
    };
    let mut named = ModulesNamed {
        modules: VecDeque::new(),
        held: memory.growing_room(),
    };
    for _ in 0..count {
        let Some(module) = module_at(cache, order, names_a_stream)? else {
            return Ok(PerformanceCache::Unreadable);
        };
        if !named
            .held
            .grown_by(MODULE_HELD_BYTES.saturating_add(module.name_bytes()))
        {
            return Ok(PerformanceCache::WithoutMemory);
        }
        named.modules.push_back(module);
    }
    Ok(PerformanceCache::Names(named))
}

fn past_the_references<S: ObjectBytes>(
    cache: &mut FieldsInOrder<S>,
) -> Result<Option<ByteOrder>, InputError> {
    let big_endian = references_read(cache, ByteOrder::BigEndian)?;
    let little_endian = references_read(cache, ByteOrder::LittleEndian)?;
    let (order, read) = if big_endian.count > little_endian.count {
        (ByteOrder::BigEndian, big_endian)
    } else {
        (ByteOrder::LittleEndian, little_endian)
    };
    cache.at = read.end;
    Ok((read.count > 0).then_some(order))
}

fn references_read<S: ObjectBytes>(
    cache: &mut FieldsInOrder<S>,
    order: ByteOrder,
) -> Result<ReferencesRead, InputError> {
    cache.at = HEADER_BYTES;
    let mut count = 0u64;
    let mut length_at = cache.at;
    let Some(mut length) = cache.u16(order)? else {
        return Ok(ReferencesRead {
            count: 0,
            end: length_at,
        });
    };
    while length >= SHORTEST_REFERENCE_BYTES {
        let reference_at = cache.at;
        let Some(reference) = cache.run_of(length)? else {
            return Ok(ReferencesRead {
                count,
                end: reference_at,
            });
        };
        if !is_a_reference(&reference, order) {
            return Ok(ReferencesRead {
                count,
                end: length_at,
            });
        }
        length_at = cache.at;
        let Some(next) = cache.u16(order)? else {
            return Ok(ReferencesRead {
                count,
                end: cache.at,
            });
        };
        count = count.saturating_add(1);
        length = next;
        if matches!(next, 0 | NO_LENGTH) {
            cache.skip(BYTES_AFTER_THE_LAST_REFERENCE_OF_A_RUN);
            length_at = past_what_lies_between_runs(cache)?;
            let Some(first_of_the_next_run) = cache.u16(order)? else {
                return Ok(ReferencesRead {
                    count: 0,
                    end: length_at,
                });
            };
            length = first_of_the_next_run;
        }
    }
    Ok(ReferencesRead {
        count,
        end: length_at,
    })
}

fn past_what_lies_between_runs<S: ObjectBytes>(
    cache: &mut FieldsInOrder<S>,
) -> Result<u64, InputError> {
    let run_ends_at = cache.at;
    match cache.bytes()? {
        Some(between) if BETWEEN_RUNS_OF_REFERENCES.contains(&between) => {}
        Some(_) => cache.at = run_ends_at,
        None => cache.at = run_ends_at.max(cache.length()),
    }
    Ok(cache.at)
}

fn is_a_reference(reference: &[u8], order: ByteOrder) -> bool {
    let mut characters = first_bytes_of_the_characters(reference, order);
    characters.next() == Some(b'*')
        && characters.next() == Some(b'\\')
        && characters
            .next()
            .is_some_and(|kind| REFERENCE_KINDS.contains(&kind.to_ascii_lowercase()))
}

fn first_bytes_of_the_characters(
    written: &[u8],
    order: ByteOrder,
) -> impl Iterator<Item = u8> + '_ {
    let bytes_a_character = match order {
        ByteOrder::LittleEndian => 2,
        ByteOrder::BigEndian => 1,
    };
    written
        .chunks_exact(bytes_a_character)
        .filter_map(|character| character.first().copied())
}

fn module_count<S: ObjectBytes>(
    cache: &mut FieldsInOrder<S>,
    order: ByteOrder,
) -> Result<Option<u16>, InputError> {
    loop {
        match cache.bytes()? {
            Some(END_OF_THE_REFERENCES) => break,
            Some(_) => {}
            None => return Ok(None),
        }
    }
    let end = cache.at;
    cache.at = end.saturating_sub(3);
    let ended_a_byte_before = cache.bytes()? == Some(END_OF_THE_REFERENCES);
    cache.at = if ended_a_byte_before {
        end.saturating_sub(1)
    } else {
        end
    };
    for bytes_after in [0, BYTES_BEFORE_THE_MODULE_COUNT] {
        let Some(length) = cache.u16(order)? else {
            return Ok(None);
        };
        cache.skip(length_or_none(length).saturating_add(bytes_after));
    }
    cache.u16(order)
}

fn length_or_none(length: u16) -> u64 {
    if length == NO_LENGTH {
        0
    } else {
        u64::from(length)
    }
}

fn module_at<S: ObjectBytes>(
    cache: &mut FieldsInOrder<S>,
    order: ByteOrder,
    names_a_stream: &dyn Fn(&str) -> bool,
) -> Result<Option<ModuleAt>, InputError> {
    let Some(length) = cache.u16(order)? else {
        return Ok(None);
    };
    let Some(written) = cache.run_of(length)? else {
        return Ok(None);
    };
    let Some(stream_name) = stream_name(&written, order).filter(|name| names_a_stream(name)) else {
        return Ok(None);
    };
    let Some(length) = cache.u16(order)? else {
        return Ok(None);
    };
    cache.skip(u64::from(length));
    let Some(length) = cache.u16(order)? else {
        return Ok(None);
    };
    if length == NO_LENGTH {
        cache.skip(2);
        let Some(length) = cache.u16(order)? else {
            return Ok(None);
        };
        cache.skip(u64::from(length).saturating_add(8));
    } else {
        cache.skip(u64::from(length).saturating_add(10));
    }
    let Some(count) = cache.u16(order)? else {
        return Ok(None);
    };
    cache.skip(u64::from(count).saturating_mul(8).saturating_add(5));
    let Some(offset) = cache.u32(order)? else {
        return Ok(None);
    };
    cache.skip(2);
    Ok(Some(ModuleAt {
        stream_name,
        offset,
    }))
}

fn stream_name(written: &[u8], order: ByteOrder) -> Option<String> {
    let mut name = String::new();
    let mut characters = first_bytes_of_the_characters(written, order).peekable();
    if characters.peek() == Some(&0) {
        return None;
    }
    while let Some(character) = characters.next() {
        if (0x20..0x7f).contains(&character) {
            name.push(char::from(character.to_ascii_lowercase()));
        } else if character < LOWEST_CONTROL_CHARACTER_WITHOUT_A_DIGIT {
            name.push('_');
            name.push(char::from(b'0'.saturating_add(character)));
            name.push('_');
        } else if order == ByteOrder::BigEndian && characters.peek().is_none() {
            break;
        } else {
            return None;
        }
    }
    (!name.is_empty()).then_some(name)
}

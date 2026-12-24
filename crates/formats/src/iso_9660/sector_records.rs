use crate::iso_9660::directory_records::{DirectoryRecord, LONGEST_RECORD_READ, NAME_AT};

const BYTES_COMPARED_AT_ONCE: usize = 32;

pub const SECTOR_BYTES: usize = 2048;

pub struct RecordsInASector {
    bytes: Box<[u8; SECTOR_BYTES]>,
    end: usize,
    at: usize,
    block_bytes: usize,
    standing: Standing,
    searched: bool,
    a_length_was_broken: bool,
    comes_back_to: Option<usize>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Standing {
    WhereARecordBegins,
    Anywhere,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FoundWhere {
    InItsPlace { nth: u32 },
    BehindAnotherOnesName,
    Elsewhere,
}

pub enum NextRecord<'b> {
    Record {
        at: usize,
        record: DirectoryRecord<'b>,
        found: FoundWhere,
    },
    BrokenPlace,
    AboutToSearch {
        bytes: usize,
    },
    Ended,
}

struct Step {
    at: usize,
    next: usize,
    standing: Standing,
}

impl RecordsInASector {
    pub fn of(bytes: Box<[u8; SECTOR_BYTES]>, start: usize, end: usize, block_bytes: u32) -> Self {
        Self {
            bytes,
            end,
            at: start,
            block_bytes: usize::try_from(block_bytes).unwrap_or(SECTOR_BYTES),
            standing: Standing::WhereARecordBegins,
            searched: false,
            a_length_was_broken: false,
            comes_back_to: None,
        }
    }

    pub fn next(&mut self, records_before: u32) -> NextRecord<'_> {
        if std::mem::take(&mut self.a_length_was_broken) {
            return NextRecord::BrokenPlace;
        }
        while self.at < self.end {
            if let Some(back) = self.comes_back_to
                && self.at >= back
            {
                self.at = back;
                self.standing = Standing::WhereARecordBegins;
                self.comes_back_to = None;
                continue;
            }
            let at = self.at;
            if self.standing == Standing::Anywhere && !self.searched {
                self.searched = true;
                return NextRecord::AboutToSearch {
                    bytes: self.end.saturating_sub(at),
                };
            }
            let record = self.record_from(at);
            let is_whole = record.fields_agree();
            let length_fits = record.length_fits();
            let was_behind_a_name = self.comes_back_to.is_some();
            let mut comes_back_to = self.comes_back_to;
            let step = match self.standing {
                Standing::WhereARecordBegins if record.length() == 0 && !is_whole => {
                    self.at = self.after_an_ended_block(at);
                    if self.at >= self.end || self.at.is_multiple_of(self.block_bytes) {
                        continue;
                    }
                    self.standing = Standing::Anywhere;
                    continue;
                }
                Standing::WhereARecordBegins if length_fits => {
                    let next = at.saturating_add(record.length());
                    self.hidden_behind_the_name_of(&record, at).map_or(
                        Step {
                            at,
                            next,
                            standing: Standing::WhereARecordBegins,
                        },
                        |hidden_at| {
                            comes_back_to = Some(next);
                            Step {
                                at,
                                next: hidden_at,
                                standing: Standing::Anywhere,
                            }
                        },
                    )
                }
                Standing::WhereARecordBegins if is_whole => {
                    self.a_length_was_broken = true;
                    Step {
                        at,
                        next: at.saturating_add(NAME_AT),
                        standing: Standing::Anywhere,
                    }
                }
                Standing::WhereARecordBegins => {
                    self.standing = Standing::Anywhere;
                    self.at = at.saturating_add(1);
                    return NextRecord::BrokenPlace;
                }
                Standing::Anywhere if is_whole && length_fits && comes_back_to.is_some() => Step {
                    at,
                    next: at.saturating_add(record.length_up_to_its_name()),
                    standing: Standing::Anywhere,
                },
                Standing::Anywhere if is_whole && length_fits => Step {
                    at,
                    next: at.saturating_add(record.length()),
                    standing: Standing::WhereARecordBegins,
                },
                Standing::Anywhere => {
                    self.at = at.saturating_add(1);
                    continue;
                }
            };
            let found = match self.standing {
                Standing::WhereARecordBegins => FoundWhere::InItsPlace {
                    nth: records_before,
                },
                Standing::Anywhere if was_behind_a_name => FoundWhere::BehindAnotherOnesName,
                Standing::Anywhere => FoundWhere::Elsewhere,
            };
            self.at = step.next;
            self.comes_back_to = comes_back_to;
            self.standing = step.standing;
            return NextRecord::Record {
                at: step.at,
                record: self.record_from(step.at),
                found,
            };
        }
        NextRecord::Ended
    }

    fn record_from(&self, at: usize) -> DirectoryRecord<'_> {
        let rest = self.bytes.get(at..self.end).unwrap_or_default();
        DirectoryRecord::at_the_start_of(rest.get(..LONGEST_RECORD_READ).unwrap_or(rest))
    }

    fn hidden_behind_the_name_of(&self, record: &DirectoryRecord<'_>, at: usize) -> Option<usize> {
        let after_its_name = at.saturating_add(record.length_up_to_its_name());
        let within = self.bytes.get(after_its_name..self.end).unwrap_or_default();
        let hidden = DirectoryRecord::at_the_start_of(within);
        (after_its_name < at.saturating_add(record.length())
            && hidden.fields_agree()
            && hidden.length_fits())
        .then_some(after_its_name)
    }

    fn after_an_ended_block(&self, at: usize) -> usize {
        let next_block = at
            .checked_div(self.block_bytes)
            .and_then(|block| block.checked_add(1)?.checked_mul(self.block_bytes))
            .unwrap_or(self.end)
            .min(self.end);
        let rest = self.bytes.get(at..next_block).unwrap_or_default();
        first_byte_set(rest).map_or(next_block, |stale| at.saturating_add(stale))
    }
}

fn first_byte_set(bytes: &[u8]) -> Option<usize> {
    let blank = bytes
        .as_chunks::<BYTES_COMPARED_AT_ONCE>()
        .0
        .iter()
        .take_while(|chunk| chunk.iter().fold(0, |all, byte| all | byte) == 0)
        .count()
        .saturating_mul(BYTES_COMPARED_AT_ONCE);
    let set = bytes.get(blank..)?.iter().position(|byte| *byte != 0)?;
    Some(blank.saturating_add(set))
}

#[cfg(test)]
mod tests {
    use super::first_byte_set;

    #[test]
    fn the_first_byte_set_is_found_wherever_it_stands() {
        for length in [0, 1, 31, 32, 33, 100] {
            assert_eq!(first_byte_set(&vec![0; length]), None);
            for at in 0..length {
                let mut bytes = vec![0; length];
                if let Some(rest) = bytes.get_mut(at..) {
                    rest.fill(1);
                }
                assert_eq!(first_byte_set(&bytes), Some(at));
            }
        }
    }
}

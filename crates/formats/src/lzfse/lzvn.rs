use crate::lzfse::Stop;
use crate::lzfse::commands::{Command, Commands, Match};
use crate::lzfse::feed::Feed;

const BYTES_AFTER_THE_END_OPCODE: usize = 7;
const SHORTEST_MATCH_BESIDE_LITERALS: u8 = 3;
const SHORTEST_LONG_RUN: usize = 16;

pub struct LzvnOpcodes {
    payload_left: Option<usize>,
    distance: usize,
}

impl LzvnOpcodes {
    pub fn within(payload_bytes: u32) -> Self {
        Self {
            payload_left: Some(usize::try_from(payload_bytes).unwrap_or(usize::MAX)),
            distance: 0,
        }
    }

    pub const fn until_their_end() -> Self {
        Self {
            payload_left: None,
            distance: 0,
        }
    }

    fn take_from_the_payload(&mut self, bytes: usize) -> Result<(), Stop> {
        if let Some(left) = &mut self.payload_left {
            *left = left.checked_sub(bytes).ok_or(Stop::Failed)?;
        }
        Ok(())
    }

    fn byte(&mut self, feed: &mut Feed<'_>) -> Result<u8, Stop> {
        self.take_from_the_payload(1)?;
        feed.byte()
    }

    fn matched(&self, length: usize) -> Match {
        Match {
            length,
            distance: self.distance,
        }
    }

    fn ended(&mut self, feed: &mut Feed<'_>) -> Result<(), Stop> {
        self.take_from_the_payload(BYTES_AFTER_THE_END_OPCODE)?;
        feed.skip(BYTES_AFTER_THE_END_OPCODE)?;
        match self.payload_left {
            None | Some(0) => Ok(()),
            Some(_) => Err(Stop::Failed),
        }
    }

    fn run(&mut self, opcode: u8, feed: &mut Feed<'_>) -> Result<usize, Stop> {
        Ok(match opcode & 0x0f {
            0 => usize::from(self.byte(feed)?).wrapping_add(SHORTEST_LONG_RUN),
            short => usize::from(short),
        })
    }

    fn medium_distance(&mut self, opcode: u8, feed: &mut Feed<'_>) -> Result<Command, Stop> {
        let low = self.byte(feed)?;
        let high = self.byte(feed)?;
        let word = usize::from(u16::from_le_bytes([low, high]));
        self.distance = word >> 2;
        let beyond_the_shortest = ((opcode & 7) << 2) | (low & 3);
        Ok(Command {
            literals: usize::from((opcode >> 3) & 3),
            matched: Some(self.matched(usize::from(
                beyond_the_shortest.wrapping_add(SHORTEST_MATCH_BESIDE_LITERALS),
            ))),
        })
    }

    fn other_distance(&mut self, opcode: u8, feed: &mut Feed<'_>) -> Result<Command, Stop> {
        match opcode & 7 {
            6 => {}
            7 => {
                let low = self.byte(feed)?;
                let high = self.byte(feed)?;
                self.distance = usize::from(u16::from_le_bytes([low, high]));
            }
            high => {
                let low = self.byte(feed)?;
                self.distance = usize::from(u16::from_le_bytes([low, high]));
            }
        }
        Ok(Command {
            literals: usize::from(opcode >> 6),
            matched: Some(self.matched(usize::from(
                ((opcode >> 3) & 7).wrapping_add(SHORTEST_MATCH_BESIDE_LITERALS),
            ))),
        })
    }
}

impl Commands for LzvnOpcodes {
    fn next(&mut self, feed: &mut Feed<'_>) -> Result<Option<Command>, Stop> {
        let opcode = self.byte(feed)?;
        Ok(Some(match opcode {
            0x06 => return self.ended(feed).map(|()| None),
            0x0e | 0x16 => Command::default(),
            0x1e | 0x26 | 0x2e | 0x36 | 0x3e | 0x70..=0x7f | 0xd0..=0xdf => {
                return Err(Stop::Failed);
            }
            0xa0..=0xbf => self.medium_distance(opcode, feed)?,
            0xe0..=0xef => Command {
                literals: self.run(opcode, feed)?,
                matched: None,
            },
            0xf0..=0xff => {
                let length = self.run(opcode, feed)?;
                Command {
                    literals: 0,
                    matched: Some(self.matched(length)),
                }
            }
            0x00..=0x6f | 0x80..=0x9f | 0xc0..=0xcf => self.other_distance(opcode, feed)?,
        }))
    }

    fn literals(&mut self, feed: &mut Feed<'_>, into: &mut [u8]) -> Result<usize, Stop> {
        let most = self.payload_left.unwrap_or(usize::MAX).min(into.len());
        if most == 0 {
            return Err(Stop::Failed);
        }
        let read = feed.read_some(into.get_mut(..most).unwrap_or_default())?;
        self.take_from_the_payload(read)?;
        Ok(read)
    }
}

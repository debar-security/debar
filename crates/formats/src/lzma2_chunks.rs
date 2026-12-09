use debar_matching::{SetupWork, WorkMeter};
use debar_platform::input::InputError;

const END_OF_CHUNKS: u8 = 0x00;
const LAST_UNCOMPRESSED_CONTROL: u8 = 0x02;
const FIRST_LZMA_CONTROL: u8 = 0x80;
const FIRST_LZMA_CONTROL_WITH_PROPERTIES: u8 = 0xc0;
const UNCOMPRESSED_HEADER_BYTES: u8 = 2;
const LZMA_HEADER_BYTES: u8 = 4;
const PROPERTIES_BYTES: u8 = 1;
const PACKED_SIZE_BYTES: [u8; 2] = [2, 3];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Awaiting {
    Control,
    UncompressedHeader { left: u8, size: u32 },
    LzmaHeader { read: u8, length: u8, packed: u32 },
    Payload { left: u32 },
    Nothing,
}

pub struct Lzma2Chunks {
    awaiting: Awaiting,
    work: WorkMeter,
}

impl Lzma2Chunks {
    #[must_use]
    pub const fn new(work: WorkMeter) -> Self {
        Self {
            awaiting: Awaiting::Control,
            work,
        }
    }

    pub fn consumed(&mut self, bytes: &[u8]) -> Result<(), InputError> {
        let mut at = 0usize;
        while let Some(byte) = bytes.get(at).copied() {
            if let Awaiting::Payload { left } = self.awaiting {
                let available = u32::try_from(bytes.len().saturating_sub(at)).unwrap_or(u32::MAX);
                let skipped = left.min(available);
                at = at.saturating_add(usize::try_from(skipped).unwrap_or(usize::MAX));
                self.awaiting = match left.saturating_sub(skipped) {
                    0 => Awaiting::Control,
                    left => Awaiting::Payload { left },
                };
                continue;
            }
            self.awaiting = self.after(byte)?;
            at = at.saturating_add(1);
        }
        Ok(())
    }

    fn after(&self, byte: u8) -> Result<Awaiting, InputError> {
        Ok(match self.awaiting {
            Awaiting::Control => self.chunk_begun(byte)?,
            Awaiting::UncompressedHeader { left, size } => {
                let size = size << 8 | u32::from(byte);
                match left {
                    1 => Awaiting::Payload {
                        left: size.saturating_add(1),
                    },
                    _ => Awaiting::UncompressedHeader {
                        left: left.saturating_sub(1),
                        size,
                    },
                }
            }
            Awaiting::LzmaHeader {
                read,
                length,
                packed,
            } => {
                let packed = if PACKED_SIZE_BYTES.contains(&read) {
                    packed << 8 | u32::from(byte)
                } else {
                    packed
                };
                let read = read.saturating_add(1);
                if read >= length {
                    Awaiting::Payload {
                        left: packed.saturating_add(1),
                    }
                } else {
                    Awaiting::LzmaHeader {
                        read,
                        length,
                        packed,
                    }
                }
            }
            Awaiting::Payload { left } => Awaiting::Payload { left },
            Awaiting::Nothing => Awaiting::Nothing,
        })
    }

    fn chunk_begun(&self, control: u8) -> Result<Awaiting, InputError> {
        if control == END_OF_CHUNKS
            || (LAST_UNCOMPRESSED_CONTROL < control && control < FIRST_LZMA_CONTROL)
        {
            return Ok(Awaiting::Nothing);
        }
        self.work
            .charge_setup_within_the_budget(SetupWork::Lzma2Chunk)?;
        Ok(if control < FIRST_LZMA_CONTROL {
            Awaiting::UncompressedHeader {
                left: UNCOMPRESSED_HEADER_BYTES,
                size: 0,
            }
        } else {
            let properties = if control >= FIRST_LZMA_CONTROL_WITH_PROPERTIES {
                PROPERTIES_BYTES
            } else {
                0
            };
            Awaiting::LzmaHeader {
                read: 0,
                length: LZMA_HEADER_BYTES.saturating_add(properties),
                packed: 0,
            }
        })
    }
}

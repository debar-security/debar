use std::io;

use memmap2::MmapMut;

pub struct UntouchedMemory(MmapMut);

impl UntouchedMemory {
    pub fn of_zeros(length: usize) -> io::Result<Self> {
        MmapMut::map_anon(length).map(Self)
    }

    pub fn bytes_mut(&mut self) -> &mut [u8] {
        &mut self.0
    }
}

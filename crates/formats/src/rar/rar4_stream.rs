use crate::decoder_history::DecoderHistory;
use crate::module::ModuleError;
use crate::object::Object;
use crate::rar::rar_bits::PackedBits;
use crate::rar::rar_window::RarWindow;
use crate::rar::rar3_releases::Releases;

const OLD_DISTANCES: usize = 4;

pub struct Rar4Stream {
    pub(super) window: RarWindow,
    pub(super) position: u64,
    pub(super) releases: Releases,
    pub(super) old_distances: [u32; OLD_DISTANCES],
    pub(super) newest_distance_at: usize,
    pub(super) last_distance: u32,
    pub(super) last_length: u32,
}

impl Rar4Stream {
    pub const fn new(window: RarWindow, filter_memory: DecoderHistory) -> Self {
        Self {
            window,
            position: 0,
            releases: Releases::new(filter_memory),
            old_distances: [0; OLD_DISTANCES],
            newest_distance_at: 0,
            last_distance: 0,
            last_length: 0,
        }
    }

    pub fn started(&mut self, solid: bool) {
        if !solid {
            self.position = 0;
            self.releases.start_a_stream();
            self.old_distances = [0; OLD_DISTANCES];
            self.newest_distance_at = 0;
            self.last_distance = 0;
            self.last_length = 0;
        }
        self.releases.start_an_entry();
    }

    pub fn grow_the_window(
        &mut self,
        larger: RarWindow,
        packed: &Object<'_>,
    ) -> Result<(), ModuleError> {
        packed.charge_decoded(usize::try_from(larger.size()).unwrap_or(usize::MAX))?;
        self.window = self.window.grown_into(larger, self.position);
        Ok(())
    }

    pub fn put(&mut self, byte: u8) {
        let mask = self.window.mask();
        self.window.set(self.position & mask, byte);
        self.position = self.position.wrapping_add(1) & mask;
    }

    pub fn written(&mut self, bytes: &[u8]) {
        self.window.write(self.position, bytes);
        let length = u64::try_from(bytes.len()).unwrap_or(0);
        self.position = self.position.wrapping_add(length) & self.window.mask();
    }

    pub fn copied(
        &mut self,
        length: u32,
        distance: u32,
        bits: &mut PackedBits<'_>,
    ) -> Result<(), ModuleError> {
        bits.note_bytes_copied(u64::from(length))?;
        self.window
            .copy_from_behind(self.position, u64::from(distance), u64::from(length));
        self.position = self.position.wrapping_add(u64::from(length)) & self.window.mask();
        Ok(())
    }

    pub fn pushed_into_the_ring(&mut self, distance: u32) {
        if let Some(slot) = self
            .old_distances
            .get_mut(self.newest_distance_at & (OLD_DISTANCES - 1))
        {
            *slot = distance;
        }
        self.newest_distance_at = self.newest_distance_at.wrapping_add(1);
    }

    pub fn back_in_the_ring(&self, back: usize) -> u32 {
        self.old_distances
            .get(self.newest_distance_at.wrapping_sub(back) & (OLD_DISTANCES - 1))
            .copied()
            .unwrap_or(0)
    }

    pub fn last_match_set(&mut self, length: u32, distance: u32) {
        self.last_length = length;
        self.last_distance = distance;
    }
}

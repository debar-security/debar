use crate::decoder_history::DecoderHistory;
use crate::module::ModuleError;
use crate::object::Object;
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
        packed.charge_decoded_byte_by_byte(
            usize::try_from(self.window.size()).unwrap_or(usize::MAX),
        )?;
        self.window = self.window.grown_into(larger, self.position);
        Ok(())
    }

    pub fn put(&mut self, byte: u8) {
        let mask = self.window.mask();
        self.window.set(self.position & mask, byte);
        self.position = self.position.wrapping_add(1) & mask;
    }

    pub fn copied(
        &mut self,
        length: u32,
        distance: u32,
        packed: &Object<'_>,
    ) -> Result<(), ModuleError> {
        packed.charge_decoded_byte_by_byte(usize::try_from(length).unwrap_or(usize::MAX))?;
        let mask = self.window.mask();
        for _ in 0..length {
            let from = self.position.wrapping_sub(u64::from(distance)) & mask;
            let byte = self.window.byte(from);
            self.put(byte);
        }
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

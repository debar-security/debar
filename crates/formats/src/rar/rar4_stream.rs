use crate::decoder_history::DecoderHistory;
use crate::module::ModuleError;
use crate::object::Object;
use crate::rar::rar_bits::PackedBits;
use crate::rar::rar_window::RarWindow;
use crate::rar::rar3_releases::Releases;
use crate::rar::rar4_matches::RememberedMatches;

pub struct Rar4Stream {
    pub(super) window: RarWindow,
    pub(super) position: u64,
    pub(super) releases: Releases,
    pub(super) matches: RememberedMatches,
}

impl Rar4Stream {
    pub const fn new(window: RarWindow, filter_memory: DecoderHistory) -> Self {
        Self {
            window,
            position: 0,
            releases: Releases::new(filter_memory),
            matches: RememberedMatches::new(),
        }
    }

    pub fn started(&mut self, solid: bool) {
        if !solid {
            self.position = 0;
            self.releases.start_a_stream();
            self.matches = RememberedMatches::new();
        }
        self.releases.start_an_entry();
    }

    pub fn grow_the_window(
        &mut self,
        larger: RarWindow,
        packed: &Object<'_>,
    ) -> Result<(), ModuleError> {
        self.window = self.window.grown_into(larger, self.position, packed)?;
        Ok(())
    }

    pub fn put(&mut self, byte: u8, bits: &mut PackedBits<'_>) {
        self.window.set(self.position, byte, bits.tally());
        self.position = self.position.wrapping_add(1) & self.window.mask();
    }

    pub fn written(&mut self, bytes: &[u8], bits: &mut PackedBits<'_>) {
        self.window.write(self.position, bytes, bits.tally());
        let length = u64::try_from(bytes.len()).unwrap_or(0);
        self.position = self.position.wrapping_add(length) & self.window.mask();
    }

    pub fn copied(
        &mut self,
        length: u32,
        distance: u32,
        bits: &mut PackedBits<'_>,
    ) -> Result<(), ModuleError> {
        self.window.copy_from_behind(
            self.position,
            u64::from(distance),
            u64::from(length),
            bits.tally(),
        )?;
        self.position = self.position.wrapping_add(u64::from(length)) & self.window.mask();
        Ok(())
    }
}

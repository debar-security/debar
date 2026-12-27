use debar_platform::input::{InputError, ObjectBytes};

use crate::lha::crc16::Crc16;
use crate::object::Object;

const BYTES_BETWEEN_DIGESTS: u64 = 1024;
const BYTES_DIGESTED_FOR_A_UNIT: u64 = 4;
const UNITS_TO_JOIN_DIGESTS: u64 = 160;

pub struct Digests {
    from: u64,
    up_to_each: Vec<Crc16>,
    last: Crc16,
}

impl Digests {
    pub const fn none() -> Self {
        Self {
            from: 0,
            up_to_each: Vec::new(),
            last: Crc16::nothing(),
        }
    }

    pub fn between(
        &mut self,
        archive: &Object<'_>,
        from: u64,
        to: u64,
    ) -> Result<Crc16, InputError> {
        archive
            .work()
            .charge_within_the_budget(UNITS_TO_JOIN_DIGESTS)?;
        if to.saturating_sub(from) <= BYTES_BETWEEN_DIGESTS {
            return digested_from(Crc16::default(), archive, from, to);
        }
        if self.up_to_each.is_empty() {
            self.from = from;
            self.up_to_each.push(Crc16::default());
        }
        let before = self.up_to(archive, from)?;
        let all = self.up_to(archive, to)?;
        Ok(all.without(before.followed_by_blanks(to.saturating_sub(from))))
    }

    fn up_to(&mut self, archive: &Object<'_>, at: u64) -> Result<Crc16, InputError> {
        let index = at.saturating_sub(self.from) / BYTES_BETWEEN_DIGESTS;
        let index = usize::try_from(index).unwrap_or(usize::MAX);
        while self.up_to_each.len() <= index {
            let from = self.place_of(self.up_to_each.len().saturating_sub(1));
            self.last = digested_from(
                self.last,
                archive,
                from,
                from.saturating_add(BYTES_BETWEEN_DIGESTS),
            )?;
            self.up_to_each.push(self.last);
        }
        let so_far = self.up_to_each.get(index).copied().unwrap_or_default();
        digested_from(so_far, archive, self.place_of(index), at)
    }

    fn place_of(&self, index: usize) -> u64 {
        u64::try_from(index)
            .unwrap_or(u64::MAX)
            .saturating_mul(BYTES_BETWEEN_DIGESTS)
            .saturating_add(self.from)
    }
}

pub fn digested_from(
    mut crc: Crc16,
    archive: &Object<'_>,
    from: u64,
    to: u64,
) -> Result<Crc16, InputError> {
    let mut piece = Vec::new();
    let mut at = from;
    while at < to {
        let length = to.saturating_sub(at).min(BYTES_BETWEEN_DIGESTS);
        archive
            .work()
            .charge_within_the_budget(length.div_ceil(BYTES_DIGESTED_FOR_A_UNIT))?;
        piece.resize(usize::try_from(length).unwrap_or(0), 0);
        archive.read_at(at, &mut piece)?;
        crc.update(&piece);
        at = at.saturating_add(length);
    }
    Ok(crc)
}

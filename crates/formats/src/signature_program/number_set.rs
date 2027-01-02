use super::key_places::{EMPTY, FIRST_PLACES, KeyPlaces, mixed};
use super::stored_blocks::StoredBlocks;
use super::{Run, RunStop};

const FIRST_MARK: u32 = 51;
const HELD: u64 = 1 << 32;

pub struct NumberSet {
    places: KeyPlaces,
    most_held: u32,
    held: u32,
}

impl NumberSet {
    pub fn new(run: &mut Run<'_>, blocks: &mut StoredBlocks) -> Result<Self, RunStop> {
        Ok(Self {
            places: KeyPlaces::of(run, blocks, FIRST_PLACES)?,
            most_held: FIRST_MARK,
            held: 0,
        })
    }

    pub fn count(&self) -> u32 {
        self.held
    }

    pub fn holds(&self, run: &mut Run<'_>, key: u32) -> Result<bool, RunStop> {
        Ok(place_for(&self.places, run, key)?.is_held)
    }

    pub fn add(
        &mut self,
        run: &mut Run<'_>,
        blocks: &mut StoredBlocks,
        key: u32,
    ) -> Result<(), RunStop> {
        if self.held >= self.most_held {
            self.grow(run, blocks)?;
        }
        self.held = self.held.saturating_add(put(&self.places, run, key)?);
        Ok(())
    }

    pub fn remove(&mut self, run: &mut Run<'_>, key: u32) -> Result<bool, RunStop> {
        let place = place_for(&self.places, run, key)?;
        if place.is_held {
            self.places.write(run, place.at, EMPTY)?;
            self.held = self.held.saturating_sub(1);
        }
        Ok(place.is_held)
    }

    pub fn give_back(self, run: &mut Run<'_>, blocks: &mut StoredBlocks) -> Result<(), RunStop> {
        self.places.give_back(run, blocks)
    }

    fn grow(&mut self, run: &mut Run<'_>, blocks: &mut StoredBlocks) -> Result<(), RunStop> {
        let larger = self.places.doubled(run, blocks)?;
        let mut held = 0u32;
        self.places.for_each_held(run, |run, place| {
            let key = u32::try_from(place & u64::from(u32::MAX)).unwrap_or(0);
            held = held.saturating_add(put(&larger, run, key)?);
            Ok(())
        })?;
        self.most_held = mark_after_growth(self.most_held, self.places.count());
        self.held = held;
        std::mem::replace(&mut self.places, larger).give_back(run, blocks)
    }
}

fn mark_after_growth(mark: u32, places: u32) -> u32 {
    let share = u64::from(mark)
        .saturating_mul(100)
        .checked_div(u64::from(places))
        .unwrap_or(0);
    let mark = u64::from(places).saturating_mul(2).saturating_mul(share) / 100;
    u32::try_from(mark).unwrap_or(u32::MAX)
}

struct PlaceFor {
    at: u32,
    is_held: bool,
}

fn place_for(places: &KeyPlaces, run: &mut Run<'_>, key: u32) -> Result<PlaceFor, RunStop> {
    let sought = HELD | u64::from(key);
    let mut walk = places.walk_from(mixed(key));
    loop {
        let held = places.read(run, walk.at)?;
        if held == sought || held == EMPTY {
            return Ok(PlaceFor {
                at: walk.at,
                is_held: held == sought,
            });
        }
        walk.step_on();
    }
}

fn put(places: &KeyPlaces, run: &mut Run<'_>, key: u32) -> Result<u32, RunStop> {
    let place = place_for(places, run, key)?;
    if place.is_held {
        return Ok(0);
    }
    places.write(run, place.at, HELD | u64::from(key))?;
    Ok(1)
}

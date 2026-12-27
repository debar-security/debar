const FIRST_PLACES: usize = 64;

pub fn mixed(word: u32) -> u32 {
    let mut word = word
        .wrapping_mul(1 << 15)
        .wrapping_sub(word)
        .wrapping_sub(1);
    word ^= word >> 12;
    word = word.wrapping_add(word.wrapping_mul(4));
    word ^= word >> 4;
    word = word.wrapping_mul(9).wrapping_add(word.wrapping_mul(2_048));
    word ^ (word >> 16)
}

pub fn mixed_key(key: &[u8]) -> u32 {
    let mut mix = 1u32;
    for byte in key {
        mix = mixed(mix.wrapping_add(u32::from(*byte)));
    }
    mix
}

fn walk(start: u32, places: usize) -> impl Iterator<Item = usize> {
    let start = usize::try_from(start).unwrap();
    (0..places).map(move |step| (start + step * (step + 1) / 2) % places)
}

#[derive(Clone)]
pub struct SetPlaceByPlace {
    places: Vec<Option<u32>>,
    mark: usize,
}

impl Default for SetPlaceByPlace {
    fn default() -> Self {
        Self {
            places: vec![None; FIRST_PLACES],
            mark: 51,
        }
    }
}

impl SetPlaceByPlace {
    fn place_for(&self, key: u32) -> usize {
        walk(mixed(key), self.places.len())
            .find(|at| self.places[*at].is_none_or(|held| held == key))
            .unwrap()
    }

    pub fn held(&self) -> usize {
        self.places.iter().flatten().count()
    }

    pub fn holds(&self, key: u32) -> bool {
        self.places[self.place_for(key)].is_some()
    }

    pub fn add(&mut self, key: u32) {
        if self.held() == self.mark {
            let share = self.mark * 100 / self.places.len();
            let doubled = vec![None; self.places.len() * 2];
            self.mark = doubled.len() * share / 100;
            let moved = std::mem::replace(&mut self.places, doubled);
            for key in moved.into_iter().flatten() {
                let at = self.place_for(key);
                self.places[at] = Some(key);
            }
        }
        let at = self.place_for(key);
        self.places[at] = Some(key);
    }

    pub fn remove(&mut self, key: u32) -> bool {
        let at = self.place_for(key);
        self.places[at].take().is_some()
    }
}

#[derive(Clone, PartialEq)]
enum KeyPlace {
    Empty,
    Removed,
    Held(Vec<u8>, u32),
}

pub struct MapPlaceByPlace {
    places: Vec<KeyPlace>,
    counted: usize,
}

impl Default for MapPlaceByPlace {
    fn default() -> Self {
        Self {
            places: vec![KeyPlace::Empty; FIRST_PLACES],
            counted: 0,
        }
    }
}

fn as_kept(key: &[u8]) -> Vec<u8> {
    let text = key.iter().take_while(|byte| **byte != 0).count();
    let mut kept = key[..text].to_vec();
    kept.resize(key.len(), 0);
    kept
}

impl MapPlaceByPlace {
    fn place_of(&self, key: &[u8]) -> Option<usize> {
        let kept = as_kept(key);
        walk(mixed_key(key), self.places.len())
            .take_while(|at| self.places[*at] != KeyPlace::Empty)
            .find(|at| matches!(&self.places[*at], KeyPlace::Held(held, _) if *held == kept))
    }

    pub fn find(&self, key: &[u8]) -> Option<u32> {
        match &self.places[self.place_of(key)?] {
            KeyPlace::Held(_, number) => Some(*number),
            KeyPlace::Empty | KeyPlace::Removed => None,
        }
    }

    pub fn add(&mut self, key: &[u8], number: u32) -> bool {
        if self.place_of(key).is_some() {
            return false;
        }
        if self.counted > self.places.len() * 8 / 10 {
            let doubled = vec![KeyPlace::Empty; self.places.len() * 2];
            self.counted = 0;
            for held in std::mem::replace(&mut self.places, doubled) {
                if let KeyPlace::Held(key, _) = &held {
                    let at = walk(mixed_key(key), self.places.len())
                        .find(|at| self.places[*at] == KeyPlace::Empty)
                        .unwrap();
                    self.places[at] = held;
                    self.counted += 1;
                }
            }
        }
        self.put(key, number);
        true
    }

    fn put(&mut self, key: &[u8], number: u32) {
        let kept = as_kept(key);
        let at = walk(mixed_key(key), self.places.len())
            .find(|at| match &self.places[*at] {
                KeyPlace::Empty | KeyPlace::Removed => true,
                KeyPlace::Held(held, _) => *held == kept,
            })
            .unwrap();
        self.counted += usize::from(!matches!(self.places[at], KeyPlace::Held(..)));
        self.places[at] = KeyPlace::Held(kept, number);
    }

    pub fn remove(&mut self, key: &[u8]) -> bool {
        let Some(at) = self.place_of(key) else {
            return false;
        };
        self.places[at] = KeyPlace::Removed;
        true
    }
}

pub struct Random(u64);

impl Random {
    pub fn from_seed(seed: u64) -> Self {
        Self(seed)
    }

    pub fn word(&mut self) -> u32 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        u32::try_from(self.0 >> 32).unwrap()
    }

    pub fn below(&mut self, count: usize) -> usize {
        usize::try_from(self.word()).unwrap() % count
    }
}

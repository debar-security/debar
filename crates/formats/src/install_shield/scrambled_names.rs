pub const NAME_BYTES: usize = 260;
const SCRAMBLED_WITH: [u8; 4] = [0xec, 0xca, 0x79, 0xf8];
const KEY_STARTS_AGAIN_AFTER: usize = 1024;

pub struct Unscrambler {
    key: Box<[u8; KEY_STARTS_AGAIN_AFTER]>,
    at: usize,
}

impl Unscrambler {
    pub fn for_the_name(name: &[u8]) -> Option<Self> {
        let keyed: Vec<u8> = name
            .iter()
            .take(NAME_BYTES.saturating_sub(1))
            .take_while(|byte| **byte != 0)
            .zip(SCRAMBLED_WITH.iter().cycle())
            .map(|(byte, with)| byte ^ with)
            .collect();
        if keyed.is_empty() {
            return None;
        }
        let mut key = Box::new([0; KEY_STARTS_AGAIN_AFTER]);
        for (place, byte) in key.iter_mut().zip(keyed.iter().cycle()) {
            *place = *byte;
        }
        Some(Self { key, at: 0 })
    }

    pub fn unscramble(&mut self, bytes: &mut [u8]) {
        let mut rest = bytes;
        while !rest.is_empty() {
            let key = self.key.get(self.at..).unwrap_or_default();
            let (now, after) = rest.split_at_mut(key.len().min(rest.len()));
            for (byte, with) in now.iter_mut().zip(key) {
                *byte = byte.rotate_left(4) ^ with;
            }
            self.at = self.at.saturating_add(now.len()) % KEY_STARTS_AGAIN_AFTER;
            rest = after;
        }
    }
}

const FIRST_WINDOW_BYTES: usize = 4 * 1024;

pub struct DecodedWindow {
    bytes: Vec<u8>,
    largest: usize,
}

impl DecodedWindow {
    pub fn growing_to(largest: usize) -> Self {
        Self {
            bytes: vec![0; FIRST_WINDOW_BYTES.min(largest)],
            largest,
        }
    }

    pub fn room(&mut self) -> &mut [u8] {
        &mut self.bytes
    }

    pub fn filled(&self, count: usize) -> &[u8] {
        self.bytes.get(..count).unwrap_or_default()
    }

    pub fn grow_if_filled(&mut self, count: usize) {
        let held = self.bytes.len();
        if count >= held && held < self.largest {
            self.bytes
                .resize(held.saturating_mul(2).min(self.largest), 0);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{DecodedWindow, FIRST_WINDOW_BYTES};

    const LARGEST: usize = 64 * 1024;

    #[test]
    fn a_window_starts_small_and_grows_only_when_a_call_fills_it() {
        let mut window = DecodedWindow::growing_to(LARGEST);
        assert_eq!(window.room().len(), FIRST_WINDOW_BYTES);

        window.grow_if_filled(FIRST_WINDOW_BYTES - 1);
        assert_eq!(window.room().len(), FIRST_WINDOW_BYTES);

        for _ in 0..10 {
            let held = window.room().len();
            window.grow_if_filled(held);
        }
        assert_eq!(window.room().len(), LARGEST);
    }
}

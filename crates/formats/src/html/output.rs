pub struct Output {
    bytes: Vec<u8>,
    let_go: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ready {
    Settled,
    Every,
}

impl Output {
    pub const fn new() -> Self {
        Self {
            bytes: Vec::new(),
            let_go: 0,
        }
    }

    #[inline]
    pub fn write(&mut self, byte: u8) {
        self.bytes.push(byte);
    }

    #[inline]
    pub fn write_all(&mut self, bytes: &[u8]) {
        self.bytes.extend_from_slice(bytes);
    }

    pub fn write_lowercased(&mut self, bytes: &[u8]) {
        let from = self.bytes.len();
        self.bytes.extend_from_slice(bytes);
        if let Some(written) = self.bytes.get_mut(from..) {
            written.make_ascii_lowercase();
        }
    }

    pub fn take_back_last_byte(&mut self) {
        self.bytes.pop();
    }

    pub fn length(&self) -> u64 {
        self.let_go
            .saturating_add(u64::try_from(self.bytes.len()).unwrap_or(u64::MAX))
    }

    pub fn ready(&self, ready: Ready) -> &[u8] {
        match ready {
            Ready::Every => &self.bytes,
            Ready::Settled => self
                .bytes
                .split_last()
                .map_or(&[][..], |(_, settled)| settled),
        }
    }

    pub fn let_go_of(&mut self, ready: Ready) {
        let let_go = self.ready(ready).len();
        self.bytes.drain(..let_go);
        self.let_go = self
            .let_go
            .saturating_add(u64::try_from(let_go).unwrap_or(u64::MAX));
    }
}

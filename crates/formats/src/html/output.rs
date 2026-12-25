use debar_matching::PageStep;

use crate::html::view_work::ViewWork;

const CAPACITY_KEPT_BETWEEN_CHUNKS: usize = 64 * 1024;

#[derive(Clone)]
pub struct Output {
    bytes: Vec<u8>,
    let_go: u64,
    work: ViewWork,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ready {
    Settled,
    Every,
}

impl Output {
    pub const fn new(work: ViewWork) -> Self {
        Self {
            bytes: Vec::new(),
            let_go: 0,
            work,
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

    pub fn charged_to(&self, work: &ViewWork) -> Self {
        Self {
            work: work.clone(),
            ..self.clone()
        }
    }

    pub const fn let_go(&self) -> u64 {
        self.let_go
    }

    pub const fn bytes_held(&self) -> usize {
        self.bytes.capacity()
    }

    pub const fn bytes_a_place_holds(&self) -> usize {
        self.bytes.len()
    }

    pub fn once_what_is_settled_is_let_go(&self) -> Self {
        let settled = self.ready(Ready::Settled).len();
        Self {
            bytes: self.bytes.get(settled..).unwrap_or_default().to_vec(),
            let_go: self
                .let_go
                .saturating_add(u64::try_from(settled).unwrap_or(u64::MAX)),
            work: self.work.clone(),
        }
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

    pub fn give_back_its_buffer(&mut self) {
        self.bytes.shrink_to_fit();
    }

    pub fn let_go_of(&mut self, ready: Ready) {
        let let_go = self.ready(ready).len();
        self.work.take(PageStep::ViewByteWritten, let_go);
        self.bytes.drain(..let_go);
        if self.bytes.capacity() > CAPACITY_KEPT_BETWEEN_CHUNKS {
            self.bytes.shrink_to(CAPACITY_KEPT_BETWEEN_CHUNKS);
        }
        self.let_go = self
            .let_go
            .saturating_add(u64::try_from(let_go).unwrap_or(u64::MAX));
    }
}

#[cfg(test)]
mod tests {
    use debar_matching::WorkMeter;

    use super::{CAPACITY_KEPT_BETWEEN_CHUNKS, Output, Ready};
    use crate::html::view_work::ViewWork;

    #[test]
    fn a_large_output_let_go_of_keeps_no_more_than_a_chunks_capacity() {
        let mut output = Output::new(ViewWork::charged_to(WorkMeter::unlimited()));
        output.write_all(&vec![b'a'; 4 * 1024 * 1024]);
        output.write(b'z');

        output.let_go_of(Ready::Settled);

        assert!(output.bytes.capacity() <= CAPACITY_KEPT_BETWEEN_CHUNKS);
        assert_eq!(output.ready(Ready::Every), b"z");
        assert_eq!(output.length(), 4 * 1024 * 1024 + 1);
    }
}

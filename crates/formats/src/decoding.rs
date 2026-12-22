#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decoding {
    Going,
    Ended,
    CutShort,
    Failed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Filled {
    pub written: usize,
    pub decoding: Decoding,
}

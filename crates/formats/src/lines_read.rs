#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Decoded {
    AsWritten,
    Base64,
    Base64StartedAgainAfterPadding,
    Base64WithPaddingPassedOver,
    QuotedPrintable,
    Uuencoded,
    YEnc,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadBecause {
    TheHeadersStateOnlyThis,
    ItMayBeReadSoToo,
    ItsBlocksAreSought,
    ABlockIsAnnounced { at: u64, whole: bool },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinesRead {
    pub from: u64,
    pub to: u64,
    pub decoded: Decoded,
    pub put_before: u8,
    pub because: ReadBecause,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpenedMessage {
    pub opening: u64,
    pub content_from: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlreadyRead {
    LinesScannedInAPart(LinesRead),
    ContentStartsAt(u64),
    ABinHexFileStartsAt(u64),
    APartEndsAtItsDelimiter { from: u64, to: u64 },
    TheSameMessage { before: OpenedMessage },
}

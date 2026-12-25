use super::rar_archive::{Archive, Entry, Format};
use super::rar3_ppmd_encoding::{PpmdEncoder, PpmdHeader};
use super::{rar3_compression, rar5_compression, rar15_compression, rar20_compression};

const PPMD_ORDER: u32 = 6;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PackedBy {
    Rar5Stored,
    Rar5,
    Rar5Solid,
    Rar4Stored,
    Rar29,
    Rar29Solid,
    Rar29Ppmd,
    Rar20,
    Rar20Solid,
    Rar15,
    Rar15Solid,
}

impl PackedBy {
    pub const ALL: [Self; 11] = [
        Self::Rar5Stored,
        Self::Rar5,
        Self::Rar5Solid,
        Self::Rar4Stored,
        Self::Rar29,
        Self::Rar29Solid,
        Self::Rar29Ppmd,
        Self::Rar20,
        Self::Rar20Solid,
        Self::Rar15,
        Self::Rar15Solid,
    ];

    #[must_use]
    pub const fn format(self) -> Format {
        match self {
            Self::Rar5Stored | Self::Rar5 | Self::Rar5Solid => Format::Rar5,
            Self::Rar4Stored
            | Self::Rar29
            | Self::Rar29Solid
            | Self::Rar29Ppmd
            | Self::Rar20
            | Self::Rar20Solid
            | Self::Rar15
            | Self::Rar15Solid => Format::Rar4,
        }
    }

    #[must_use]
    pub const fn is_stored(self) -> bool {
        matches!(self, Self::Rar5Stored | Self::Rar4Stored)
    }

    #[must_use]
    pub fn archive(self, files: &[&[u8]]) -> Archive {
        let archive = Archive::new(self.format(), &self.entries(files));
        if self == Self::Rar15Solid {
            archive.marked_as_solid()
        } else {
            archive
        }
    }

    fn entries(self, files: &[&[u8]]) -> Vec<Entry> {
        let mut rar29 = rar3_compression::Stream::new();
        let mut rar20 = rar20_compression::Stream::new();
        let mut rar15 = rar15_compression::Writer::new();
        files
            .iter()
            .enumerate()
            .map(|(number, contents)| {
                let entry = Entry::file(&format!("file{number}"), contents);
                let follows_another = number > 0;
                match self {
                    Self::Rar5Stored | Self::Rar4Stored => entry,
                    Self::Rar5 => entry.packed_as(rar5_compression::compressed(contents)),
                    Self::Rar5Solid => {
                        let block =
                            rar5_compression::Block::of(rar5_compression::literals(contents));
                        if follows_another {
                            entry
                                .packed_as(rar5_compression::compressed_blocks(&[
                                    block.reusing_the_tables()
                                ]))
                                .solid()
                        } else {
                            entry.packed_as(rar5_compression::compressed_blocks(&[block]))
                        }
                    }
                    Self::Rar29 => entry.packed_as(rar3_compression::compressed(contents)),
                    Self::Rar29Solid => {
                        let mut tokens = rar3_compression::literals(contents);
                        tokens.push(rar3_compression::Token::EndOfFile { new_tables: false });
                        if follows_another {
                            rar29.tokens(&tokens);
                            entry.packed_as(rar29.take_bytes()).solid()
                        } else {
                            rar29.block(&rar3_compression::Block::of(tokens));
                            entry.packed_as(rar29.take_bytes())
                        }
                    }
                    Self::Rar29Ppmd => {
                        let mut encoder = PpmdEncoder::new();
                        let mut symbols = encoder.text(contents);
                        symbols.extend(encoder.end_of_file());
                        entry.packed_as(encoder.block(PpmdHeader::reset(PPMD_ORDER, 0), &symbols))
                    }
                    Self::Rar20 | Self::Rar20Solid => {
                        let tokens: Vec<rar20_compression::Token> = contents
                            .iter()
                            .map(|byte| rar20_compression::Token::Literal(*byte))
                            .collect();
                        if self == Self::Rar20Solid && follows_another {
                            rar20.tokens(&tokens);
                            entry.packed_as(rar20.take_bytes()).solid()
                        } else {
                            rar20 = rar20_compression::Stream::new();
                            rar20.block(&rar20_compression::Block::Lz(tokens));
                            entry.packed_as(rar20.take_bytes())
                        }
                        .of_rar4_version(20)
                    }
                    Self::Rar15 | Self::Rar15Solid => {
                        if self == Self::Rar15 {
                            rar15 = rar15_compression::Writer::new();
                        }
                        entry
                            .packed_as(rar15.entry(&rar15_compression::literals(contents)))
                            .of_rar4_version(15)
                    }
                }
            })
            .collect()
    }
}

use acceptance::cabinet::{Compression, File, Folder as CabinetFolder, cabinet, cabinet_listing};
use acceptance::lzx_compression::LzxBlocks;
use acceptance::quantum_compression::QuantumMatches;

use super::{
    BesideOthers, Format, Marks, Pair, Planted, WhatFollows, texts_starting_with_each_marker,
};

pub const FORMAT: Format = Format {
    name: "cabinet",
    samples: |marks| planted_cabinets(marks).into(),
    holding: |file| {
        cabinet(&[CabinetFolder::of(
            Compression::Stored,
            vec![File::new("held", file)],
        )])
        .unwrap()
    },
    holds_multiples_of: 1,
    names_what_it_holds: false,
    beside_others: BesideOthers {
        what_follows: WhatFollows::ReadWhereItStarts,
        unread_behind_another: None,
        read_only_at_the_end: None,
        pairs: &[Pair {
            first: "cabinet",
            second: "autoit",
            unread: None,
        }],
    },
};

pub fn planted_cabinets(marks: &Marks) -> [Planted; 4] {
    [
        ("cab-stored", Compression::Stored),
        ("cab-mszip", Compression::Mszip),
        ("cab-lzx", Compression::lzx(15, LzxBlocks::Verbatim)),
        (
            "cab-quantum",
            Compression::quantum(15, QuantumMatches::WithinTheWindow),
        ),
    ]
    .map(|(name, compression)| planted_cabinet(marks, name, compression))
}

fn planted_cabinet(marks: &Marks, name: &str, compression: Compression) -> Planted {
    const SIGNATURE: usize = 8;
    const BLOCK_HEADER: usize = 8;
    let files: Vec<File> = texts_starting_with_each_marker(marks)
        .iter()
        .map(|contents| File::new("one", contents))
        .collect();
    let (first, second) = files.split_at(3);
    let folders = [first, second].map(|files| CabinetFolder::of(compression, files.to_vec()));
    let listing = [(0, 0), (0, 1), (0, 2), (1, 0), (1, 1)];
    let built = cabinet_listing(&folders, &listing).unwrap();
    let blocks = built.layout.blocks_at.concat();
    let mut structure = std::iter::once(SIGNATURE..blocks[0]).collect::<Vec<_>>();
    structure.extend(blocks.iter().map(|block| *block..block + BLOCK_HEADER));
    Planted {
        markers: marks.len(),
        fields_at_every_value: Vec::new(),
        where_bytes_come_and_go: Vec::new(),
        name: name.to_owned(),
        file: built.bytes,
        structure,
        resealed: |_| {},
    }
}

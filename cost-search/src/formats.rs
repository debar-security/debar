use std::collections::BTreeMap;

use crate::assembling::{Assembly, FilePart};
use crate::help_file_of_chunks::ordinary_chunks;
use crate::help_file_of_intervals::ordinary_intervals;
use crate::ole2_streams::ole2_parts;
use crate::opened_seeds::{opened, tar_parts, zip_parts};
use crate::recipe::{Code, NumberForm, Numbering, Part, Piece, Recipe, Times};

pub const OWN_SIGNATURES: &str = "own_signatures";
pub const CARRIED: &str = "carried_many_times";
const LENT_TO_EVERY_ARCHIVE: &str = "zip";
const LENT_TO_EVERY_CODED_FILE: &str = "plain_text";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeedFile {
    pub format: String,
    pub name: String,
    pub contents: Vec<u8>,
}

type PartsOf = fn(&[u8]) -> Vec<FilePart>;

enum PartsFrom {
    ItsOwnSeeds(PartsOf),
    TheSeedsLentToEveryArchive,
    WhatIsOrdinary(fn() -> Vec<FilePart>),
}

struct Rebuilt {
    format: &'static str,
    parts: PartsFrom,
    assemblies: &'static [Assembly],
}

const REBUILT_FROM_PARTS: [Rebuilt; 17] = [
    Rebuilt {
        format: "zip",
        parts: PartsFrom::ItsOwnSeeds(zip_parts),
        assemblies: &[Assembly::ZipStored, Assembly::ZipDeflated],
    },
    Rebuilt {
        format: "ooxml",
        parts: PartsFrom::ItsOwnSeeds(zip_parts),
        assemblies: &[Assembly::ZipDeflated],
    },
    Rebuilt {
        format: "tar",
        parts: PartsFrom::ItsOwnSeeds(tar_parts),
        assemblies: &[Assembly::Tar],
    },
    Rebuilt {
        format: "ole2",
        parts: PartsFrom::ItsOwnSeeds(ole2_parts),
        assemblies: &[Assembly::Ole2],
    },
    Rebuilt {
        format: "cpio",
        parts: PartsFrom::TheSeedsLentToEveryArchive,
        assemblies: &[Assembly::Cpio],
    },
    Rebuilt {
        format: "cabinet",
        parts: PartsFrom::TheSeedsLentToEveryArchive,
        assemblies: &[Assembly::Cabinet, Assembly::CabinetDeflated],
    },
    Rebuilt {
        format: "7z",
        parts: PartsFrom::TheSeedsLentToEveryArchive,
        assemblies: &[Assembly::SevenZipStored, Assembly::SevenZipSolid],
    },
    Rebuilt {
        format: "rar",
        parts: PartsFrom::TheSeedsLentToEveryArchive,
        assemblies: &[Assembly::Rar4, Assembly::Rar5],
    },
    Rebuilt {
        format: "egg",
        parts: PartsFrom::TheSeedsLentToEveryArchive,
        assemblies: &[Assembly::Egg, Assembly::EggSolid],
    },
    Rebuilt {
        format: "alz",
        parts: PartsFrom::TheSeedsLentToEveryArchive,
        assemblies: &[Assembly::Alz],
    },
    Rebuilt {
        format: "help_file",
        parts: PartsFrom::TheSeedsLentToEveryArchive,
        assemblies: &[Assembly::HelpFile, Assembly::HelpFileStored],
    },
    Rebuilt {
        format: "help_file",
        parts: PartsFrom::WhatIsOrdinary(ordinary_intervals),
        assemblies: &[Assembly::HelpFileOfIntervals],
    },
    Rebuilt {
        format: "help_file",
        parts: PartsFrom::WhatIsOrdinary(ordinary_chunks),
        assemblies: &[Assembly::HelpFileOfDirectoryChunks],
    },
    Rebuilt {
        format: "arj",
        parts: PartsFrom::TheSeedsLentToEveryArchive,
        assemblies: &[Assembly::ArjStored, Assembly::ArjCompressed],
    },
    Rebuilt {
        format: "lha",
        parts: PartsFrom::TheSeedsLentToEveryArchive,
        assemblies: &[Assembly::LhaStored, Assembly::LhaCompressed],
    },
    Rebuilt {
        format: "apple_disk_image",
        parts: PartsFrom::TheSeedsLentToEveryArchive,
        assemblies: &[Assembly::DiskImage, Assembly::DiskImageOfOnePartition],
    },
    Rebuilt {
        format: "nsis",
        parts: PartsFrom::TheSeedsLentToEveryArchive,
        assemblies: &[
            Assembly::NsisByBlocks,
            Assembly::NsisSolidBzip2,
            Assembly::NsisSolidLzma,
        ],
    },
];

const CODED_WHOLE: [(&str, Code); 3] = [
    ("gzip", Code::Gzip),
    ("bzip2", Code::Bzip2),
    ("xz", Code::Xz),
];

#[must_use]
pub fn formats_of(seeds: &[SeedFile]) -> Vec<String> {
    let mut formats: Vec<String> = seeds.iter().map(|seed| seed.format.clone()).collect();
    formats.sort();
    formats.dedup();
    if !formats.is_empty() {
        formats.push(CARRIED.to_owned());
    }
    formats
}

#[must_use]
pub fn recipes_of(format: &str, seeds: &[SeedFile]) -> Vec<Recipe> {
    let of = |format: &str| {
        let format = format.to_owned();
        seeds.iter().filter(move |seed| seed.format == format)
    };
    if format == OWN_SIGNATURES {
        return signature_recipes(of(format));
    }
    if format == CARRIED {
        return seeds
            .iter()
            .filter(|seed| seed.format != OWN_SIGNATURES)
            .map(carried_many_times)
            .collect();
    }
    let mut recipes: Vec<Recipe> = of(format)
        .map(|seed| Recipe::of_one_file(opened(&seed.contents)))
        .collect();
    for (coded, code) in CODED_WHOLE {
        if coded == format {
            recipes.extend(of(LENT_TO_EVERY_CODED_FILE).map(|seed| {
                Recipe::of_one_file(vec![Piece::Coded {
                    code,
                    body: vec![Piece::Literal(seed.contents.clone())],
                }])
            }));
        }
    }
    for rebuilt in REBUILT_FROM_PARTS
        .iter()
        .filter(|rebuilt| rebuilt.format == format)
    {
        let of_each_seed = |from: &str, parts_of: PartsOf| {
            of(from)
                .map(|seed| parts_of(&seed.contents))
                .filter(|parts| !parts.is_empty())
                .collect()
        };
        let lists: Vec<Vec<FilePart>> = match rebuilt.parts {
            PartsFrom::ItsOwnSeeds(parts_of) => of_each_seed(format, parts_of),
            PartsFrom::TheSeedsLentToEveryArchive => of_each_seed(LENT_TO_EVERY_ARCHIVE, zip_parts),
            PartsFrom::WhatIsOrdinary(ordinary) => vec![ordinary()],
        };
        for parts in lists {
            recipes.extend(rebuilt.assemblies.iter().map(|assembly| Recipe {
                assembly: *assembly,
                parts: parts.iter().map(part_of).collect(),
            }));
        }
    }
    recipes
}

fn carried_many_times(seed: &SeedFile) -> Recipe {
    Recipe {
        assembly: Assembly::Tar,
        parts: vec![Part {
            name: vec![
                Piece::Literal(b"carried".to_vec()),
                Piece::Number(Numbering {
                    written_as: NumberForm::Decimal,
                    first: 0,
                    step: 1,
                }),
            ],
            contents: opened(&seed.contents),
            times: Times::Scaled(1),
        }],
    }
}

fn part_of(part: &FilePart) -> Part {
    Part {
        name: vec![Piece::Literal(part.name.clone())],
        contents: opened(&part.contents),
        times: Times::Fixed(1),
    }
}

fn signature_recipes<'s>(files: impl Iterator<Item = &'s SeedFile>) -> Vec<Recipe> {
    let mut cases: BTreeMap<&str, Vec<Part>> = BTreeMap::new();
    for file in files {
        let (case, name) = file.name.split_once('/').unwrap_or(("", &file.name));
        cases.entry(case).or_default().push(Part {
            name: vec![Piece::Literal(name.as_bytes().to_vec())],
            contents: vec![Piece::Literal(file.contents.clone())],
            times: Times::Fixed(1),
        });
    }
    cases
        .into_values()
        .map(|parts| Recipe {
            assembly: Assembly::SignaturesAndAnObject,
            parts,
        })
        .collect()
}

#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

use std::path::{Path, PathBuf};

use cost_search::assembling::Assembly;
use cost_search::formats::{CARRIED, OWN_SIGNATURES, SeedFile, formats_of, recipes_of};
use cost_search::moves::changed;
use cost_search::projection::Sought;
use cost_search::random_choices::RandomChoices;
use cost_search::recipe::Recipe;
use cost_search::scan_cost::{RecipeMeter as _, ScanMeter};
use debar_clamav_signatures::{DatabaseFile, compile};
use debar_image::{Image, ImageBuilder};
use debar_platform::filesystem::{read_file, regular_files_under};

const MOST_BYTES: usize = 1 << 24;
const TRIES_OF_EACH_ASSEMBLY: usize = 200;

fn beside_the_tests(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(name)
}

fn files_in(name: &str) -> Vec<(String, Vec<u8>)> {
    let directory = beside_the_tests(name);
    regular_files_under(&directory)
        .unwrap()
        .into_iter()
        .map(|path| {
            let within = path.strip_prefix(&directory).unwrap();
            (
                within.to_str().unwrap().to_owned(),
                read_file(&path).unwrap(),
            )
        })
        .collect()
}

fn seeds() -> Vec<SeedFile> {
    files_in("seeds")
        .into_iter()
        .filter_map(|(path, contents)| {
            let (format, name) = path.split_once('/')?;
            Some(SeedFile {
                format: format.to_owned(),
                name: name.to_owned(),
                contents,
            })
        })
        .collect()
}

fn image() -> Vec<u8> {
    let files = files_in("one-signature-of-each-kind");
    let databases: Vec<DatabaseFile<'_>> = files
        .iter()
        .map(|(name, contents)| DatabaseFile { name, contents })
        .collect();
    let mut builder = ImageBuilder::new();
    compile(&databases, &mut builder).unwrap();
    builder.finish().unwrap()
}

fn kinds_opened_in(format: &str) -> Vec<String> {
    let (seeds, image) = (seeds(), image());
    let mut meter = ScanMeter::over(Image::open(&image).unwrap(), Sought::Dear).unwrap();
    let mut kinds: Vec<String> = recipes_of(format, &seeds)
        .iter()
        .flat_map(|recipe| meter.cost_of(recipe, 1, MOST_BYTES).unwrap().kinds)
        .collect();
    kinds.sort();
    kinds.dedup();
    kinds
}

#[test]
fn the_seeds_open_every_kind_a_format_module_opens() {
    let opened = kinds_opened_in(CARRIED);

    for kind in [
        "Zip",
        "Gzip",
        "Bzip2",
        "Xz",
        "SevenZip",
        "MicrosoftCabinet",
        "Rar",
        "Egg",
        "Alz",
        "Arj",
        "Lha",
        "PosixTar",
        "OldTar",
        "CpioOld",
        "CpioOdc",
        "CpioNewc",
        "MachOUniversal",
        "Ole2",
        "Pdf",
        "Flash",
        "RichText",
        "Html",
        "Mail",
        "MicrosoftHelp",
        "Text",
        "WindowsExecutable",
        "Png",
        "Gif",
        "Jpeg",
        "Tiff",
        "Graphics",
        "NullsoftInstaller",
    ] {
        assert!(opened.iter().any(|held| held == kind), "{kind}: {opened:?}");
    }
}

#[test]
fn an_archive_rebuilt_from_its_parts_is_opened_as_that_archive() {
    for (format, kind) in [
        ("zip", "Zip"),
        ("tar", "PosixTar"),
        ("cpio", "CpioNewc"),
        ("cabinet", "MicrosoftCabinet"),
        ("7z", "SevenZip"),
        ("rar", "Rar"),
        ("egg", "Egg"),
        ("alz", "Alz"),
        ("arj", "Arj"),
        ("lha", "Lha"),
        ("ole2", "Ole2"),
        ("apple_disk_image", "AppleDiskImage"),
        ("nsis", "NullsoftInstaller"),
    ] {
        let seeds = seeds();
        let image = image();
        let mut meter = ScanMeter::over(Image::open(&image).unwrap(), Sought::Dear).unwrap();
        let rebuilt: Vec<_> = recipes_of(format, &seeds)
            .into_iter()
            .filter(|recipe| recipe.parts.len() > 1)
            .collect();

        assert!(!rebuilt.is_empty(), "{format}");
        for recipe in rebuilt {
            let cost = meter.cost_of(&recipe, 1, MOST_BYTES).unwrap();
            assert!(cost.kinds.contains(kind), "{format}: {:?}", cost.kinds);
        }
    }
}

#[test]
fn every_format_has_a_seed_whose_scan_ends() {
    let seeds = seeds();
    let image = image();
    let mut meter = ScanMeter::over(Image::open(&image).unwrap(), Sought::Dear).unwrap();
    for format in formats_of(&seeds) {
        let recipes = recipes_of(&format, &seeds);
        assert!(!recipes.is_empty(), "{format}");
        for recipe in recipes {
            let cost = meter.cost_of(&recipe, 1, MOST_BYTES).unwrap();
            assert!(!cost.stopped_by_the_scan_time_limit, "{format}");
        }
    }
    assert!(
        formats_of(&seeds)
            .iter()
            .any(|format| format == OWN_SIGNATURES)
    );
}

#[test]
fn every_help_file_rebuilt_from_its_parts_is_opened_as_a_help_file() {
    let seeds = seeds();
    let image = image();
    let mut meter = ScanMeter::over(Image::open(&image).unwrap(), Sought::Dear).unwrap();
    let recipes = recipes_of("help_file", &seeds);
    let mut random = RandomChoices::from_seed(5);
    for assembly in [
        Assembly::OneFile,
        Assembly::HelpFile,
        Assembly::HelpFileStored,
        Assembly::HelpFileOfIntervals,
        Assembly::HelpFileOfDirectoryChunks,
    ] {
        let of_it: Vec<&Recipe> = recipes
            .iter()
            .filter(|recipe| recipe.assembly == assembly)
            .collect();
        assert!(!of_it.is_empty(), "{assembly:?}");
        for recipe in &of_it {
            let cost = meter.cost_of(recipe, 1, MOST_BYTES).unwrap();
            assert_eq!(
                cost.kind_of_the_file.as_deref(),
                Some("MicrosoftHelp"),
                "{assembly:?}"
            );
            assert!(cost.objects > 1, "{assembly:?}: nothing was read from it");
        }
        if matches!(
            assembly,
            Assembly::HelpFileOfIntervals | Assembly::HelpFileOfDirectoryChunks
        ) {
            for _ in 0..TRIES_OF_EACH_ASSEMBLY {
                let recipe = random.one_of(&of_it).unwrap();
                let changed = changed(recipe, recipe, &mut random);
                let Ok(cost) = meter.cost_of(&changed, 1, 4096) else {
                    continue;
                };
                assert_eq!(
                    cost.kind_of_the_file.as_deref(),
                    Some("MicrosoftHelp"),
                    "{changed:?}"
                );
            }
        }
    }
}

#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

use std::collections::BTreeSet;

use debar_clamav_signatures::{DatabaseFile, LineOutcome, compile};
use debar_image::{Category, DigestAlgorithm, HashPurpose, Image, ImageBuilder, PartitionKey};

fn image_of(name: &str, text: &str) -> (Vec<u8>, Vec<LineOutcome>) {
    let (image, mut lines) = image_of_files(&[(name, text)]);
    (image, lines.remove(0))
}

fn image_of_files(named: &[(&str, &str)]) -> (Vec<u8>, Vec<Vec<LineOutcome>>) {
    let files: Vec<DatabaseFile<'_>> = named
        .iter()
        .map(|(name, text)| DatabaseFile {
            name,
            contents: text.as_bytes(),
        })
        .collect();
    let mut builder = ImageBuilder::new();
    let account = compile(&files, &mut builder).unwrap();
    let lines = account.files.iter().map(|file| file.lines.clone());
    (builder.finish().unwrap(), lines.collect())
}

fn reported(image: &Image<'_>, hex: &str, size: u32) -> String {
    held_as(Category::Malware, image, hex, size).unwrap()
}

fn held_as(category: Category, image: &Image<'_>, hex: &str, size: u32) -> Option<String> {
    let digest: Vec<u8> = hex
        .as_bytes()
        .chunks(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect();
    let algorithm = if digest.len() == 16 {
        DigestAlgorithm::Md5
    } else {
        DigestAlgorithm::Sha256
    };
    let partition = image.hash_partition(PartitionKey {
        purpose: HashPurpose::WholeObjectDetection,
        category,
        algorithm,
    })?;
    let name = partition.lookup_exact_size(size, &digest).unwrap()?;
    Some(image.signature_name(name).unwrap().text)
}

fn same_key_lines(names: &[&str]) -> String {
    names.iter().fold(String::new(), |mut text, name| {
        text.push_str("44d88612fea8a8f36de82e1278abb02f:68:");
        text.push_str(name);
        text.push('\n');
        text
    })
}

#[test]
fn two_equal_keys_alone_report_the_one_loaded_later() {
    for names in [["A", "B"], ["B", "A"]] {
        let (bytes, outcomes) = image_of("local.hdb", &same_key_lines(&names));
        let image = Image::open(&bytes).unwrap();

        assert_eq!(
            reported(&image, "44d88612fea8a8f36de82e1278abb02f", 68),
            format!("{}.UNOFFICIAL", names[1])
        );
        assert_eq!(
            outcomes,
            [LineOutcome::ShadowedByDuplicate, LineOutcome::Compiled]
        );
    }
}

#[test]
fn three_to_seven_equal_keys_report_the_name_the_reference_measured() {
    let measured = [(3, "D3"), (4, "D3"), (5, "D4"), (6, "D4"), (7, "D5")];
    for (count, expected) in measured {
        let names: Vec<String> = (1..=count).map(|index| format!("D{index}")).collect();
        let names: Vec<&str> = names.iter().map(String::as_str).collect();
        let (bytes, _) = image_of("local.hdb", &same_key_lines(&names));
        let image = Image::open(&bytes).unwrap();

        assert_eq!(
            reported(&image, "44d88612fea8a8f36de82e1278abb02f", 68),
            format!("{expected}.UNOFFICIAL"),
            "{count} equal keys"
        );
    }
}

#[test]
fn every_duplicated_key_reports_the_name_the_written_rule_predicts_in_a_crowded_bucket() {
    let scenarios = include_str!("duplicate_hash_keys/scenarios.hdb");
    let expected = include_str!("duplicate_hash_keys/expected.tsv");
    let (bytes, _) = image_of("scenarios.hdb", scenarios);
    let image = Image::open(&bytes).unwrap();

    let mut checked = 0;
    for line in expected.lines() {
        let [digest, size, name] = line.split('\t').collect::<Vec<_>>()[..] else {
            panic!("{line:?} is not digest, size and name")
        };
        assert_eq!(
            reported(&image, digest, size.parse().unwrap()),
            format!("{name}.UNOFFICIAL"),
            "{digest} at {size}"
        );
        checked += 1;
    }
    assert_eq!(checked, 400);
}

#[test]
fn an_unwanted_hash_is_held_where_one_file_of_every_line_would_report_it() {
    let scenarios = include_str!("duplicate_hash_keys/scenarios.hdb");
    let expected = include_str!("duplicate_hash_keys/expected.tsv");
    let ends: Vec<usize> = scenarios
        .match_indices('\n')
        .map(|(end, _)| end + 1)
        .collect();
    for part in 1..8 {
        let (first, second) = scenarios.split_at(ends[ends.len() * part / 8]);
        for (files, unwanted) in [
            ([("a.hdb", first), ("b.hdu", second)], second),
            ([("a.hdu", first), ("b.hdb", second)], first),
        ] {
            let (bytes, _) = image_of_files(&files);
            let image = Image::open(&bytes).unwrap();
            let unwanted: BTreeSet<&str> = unwanted.lines().collect();

            let mut held = 0;
            for line in expected.lines() {
                let [digest, size, name] = line.split('\t').collect::<Vec<_>>()[..] else {
                    panic!("{line:?} is not digest, size and name")
                };
                let by_an_unwanted_line =
                    unwanted.contains(format!("{digest}:{size}:{name}").as_str());
                assert_eq!(
                    held_as(
                        Category::PotentiallyUnwanted,
                        &image,
                        digest,
                        size.parse().unwrap()
                    ),
                    by_an_unwanted_line.then(|| format!("{name}.UNOFFICIAL")),
                    "{digest} at {size}, {part} eighths first"
                );
                held += usize::from(by_an_unwanted_line);
            }
            assert!(held > 0);
        }
    }
}

#[test]
fn an_unwanted_hash_leaves_every_malware_hash_as_it_is_reported_without_it() {
    let scenarios = include_str!("duplicate_hash_keys/scenarios.hdb");
    let expected = include_str!("duplicate_hash_keys/expected.tsv");
    let (alone, _) = image_of("a.hdb", scenarios);
    let alone = Image::open(&alone).unwrap();
    let unwanted = scenarios.lines().rev().step_by(3);
    let unwanted: String = unwanted.flat_map(|line| [line, "\n"]).collect();
    for files in [
        [("a.hdb", scenarios), ("b.hdu", unwanted.as_str())],
        [("a.hdu", unwanted.as_str()), ("b.hdb", scenarios)],
    ] {
        let (beside, _) = image_of_files(&files);
        let beside = Image::open(&beside).unwrap();
        for line in expected.lines() {
            let [digest, size, _] = line.split('\t').collect::<Vec<_>>()[..] else {
                panic!("{line:?} is not digest, size and name")
            };
            let size = size.parse().unwrap();
            assert_eq!(
                reported(&beside, digest, size),
                reported(&alone, digest, size),
                "{digest} at {size}"
            );
        }
    }
}

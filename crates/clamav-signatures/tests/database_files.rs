#![forbid(unsafe_code)]
#![allow(
    clippy::panic,
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::string_slice,
    clippy::arithmetic_side_effects,
    clippy::format_collect,
    clippy::format_push_string
)]

use std::io::Write;

use debar_clamav_signatures::{
    Account, ContainerError, DatabaseError, DatabaseFile, DetachedSignatureInvalid, LineOutcome,
    compile,
};
use debar_image::{
    Category, DigestAlgorithm, HashPurpose, Image, ImageBuilder, Indicator, NormalisedTextTrusted,
    PartitionKey, Provenance, SignatureGroup,
};
use md5::{Digest as _, Md5};
use sha2::Sha256;

const SAMPLE: &[u8] = b"hello debar target\n";

fn md5_hex(bytes: &[u8]) -> String {
    hex(&Md5::digest(bytes))
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

struct Compiled {
    image: Vec<u8>,
    account: Account,
}

fn compile_files(files: &[(&str, &[u8])]) -> Result<Compiled, DatabaseError> {
    let files: Vec<DatabaseFile<'_>> = files
        .iter()
        .map(|(name, contents)| DatabaseFile { name, contents })
        .collect();
    let mut builder = ImageBuilder::new();
    let account = compile(&files, &mut builder)?;
    Ok(Compiled {
        image: builder.finish().unwrap(),
        account,
    })
}

fn key(purpose: HashPurpose, algorithm: DigestAlgorithm) -> PartitionKey {
    PartitionKey {
        purpose,
        category: Category::Malware,
        algorithm,
    }
}

fn found(image: &[u8], key: PartitionKey, size: u32, digest_hex: &str) -> Option<String> {
    let image = Image::open(image).unwrap();
    let digest: Vec<u8> = (0..digest_hex.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&digest_hex[at..at + 2], 16).unwrap())
        .collect();
    let partition = image.hash_partition(key)?;
    let name = partition
        .lookup_exact_size(size, &digest)
        .unwrap()
        .or_else(|| partition.lookup_any_size(&digest).unwrap())?;
    Some(image.signature_name(name).unwrap().text)
}

fn whole_object(algorithm: DigestAlgorithm) -> PartitionKey {
    key(HashPurpose::WholeObjectDetection, algorithm)
}

#[test]
fn a_loose_whole_file_md5_is_compiled_under_its_unofficial_name() {
    let line = format!("{}:19:Test.Sample-1\n", md5_hex(SAMPLE));
    let compiled = compile_files(&[("local.hdb", line.as_bytes())]).unwrap();

    assert_eq!(
        found(
            &compiled.image,
            whole_object(DigestAlgorithm::Md5),
            19,
            &md5_hex(SAMPLE)
        ),
        Some("Test.Sample-1.UNOFFICIAL".to_owned())
    );
    assert_eq!(compiled.account.files[0].lines, [LineOutcome::Compiled]);
}

#[test]
fn the_hash_length_chooses_the_algorithm_in_every_hash_file() {
    let sha256 = sha256_hex(SAMPLE);
    let sha1 = "a".repeat(40);
    let text = format!("{sha256}:19:By.Sha256\n{sha1}:19:By.Sha1\n");
    let compiled = compile_files(&[("local.hdb", text.as_bytes())]).unwrap();

    assert_eq!(
        found(
            &compiled.image,
            whole_object(DigestAlgorithm::Sha256),
            19,
            &sha256
        ),
        Some("By.Sha256.UNOFFICIAL".to_owned())
    );
    assert_eq!(
        found(
            &compiled.image,
            whole_object(DigestAlgorithm::Sha1),
            19,
            &sha1
        ),
        Some("By.Sha1.UNOFFICIAL".to_owned())
    );
}

#[test]
fn section_hashes_put_the_size_first() {
    let text = format!("4096:{}:Section.Hash\n", md5_hex(b"section"));
    let compiled = compile_files(&[("local.mdb", text.as_bytes())]).unwrap();

    assert_eq!(
        found(
            &compiled.image,
            key(
                HashPurpose::ExecutableSectionDetection,
                DigestAlgorithm::Md5
            ),
            4096,
            &md5_hex(b"section")
        ),
        Some("Section.Hash.UNOFFICIAL".to_owned())
    );
}

#[test]
fn import_table_hashes_compile_by_size_or_for_any_size_at_every_level() {
    let text = format!(
        "{}:10:By.Size\n{}:*:Any.Size\n{}:11:Too.New:255\n",
        md5_hex(b"a.f"),
        sha256_hex(b"b.g"),
        md5_hex(b"c.h"),
    );
    let compiled = compile_files(&[("local.imp", text.as_bytes())]).unwrap();
    let imports = |algorithm| key(HashPurpose::ExecutableImportDetection, algorithm);

    assert_eq!(compiled.account.files[0].kind, "import table hashes");
    assert_eq!(
        compiled.account.files[0].lines,
        [
            LineOutcome::Compiled,
            LineOutcome::Compiled,
            LineOutcome::OutsideFunctionalityLevel
        ]
    );
    assert_eq!(
        found(
            &compiled.image,
            imports(DigestAlgorithm::Md5),
            10,
            &md5_hex(b"a.f")
        ),
        Some("By.Size.UNOFFICIAL".to_owned())
    );
    assert_eq!(
        found(
            &compiled.image,
            imports(DigestAlgorithm::Sha256),
            7,
            &sha256_hex(b"b.g")
        ),
        Some("Any.Size.UNOFFICIAL".to_owned())
    );
}

#[test]
fn import_table_hashes_switched_off_by_a_line_are_accounted_as_such() {
    let hashes = format!("{}:*:Own.Imports\n", md5_hex(b"a.f"));
    let compiled = compile_files(&[
        (
            "own.hdb",
            format!("{}:19:Own.File\n", md5_hex(SAMPLE)).as_bytes(),
        ),
        ("own.imp", hashes.as_bytes()),
        ("own.cfg", b"PE:0x7ff7f:0:255\n"),
    ])
    .unwrap();
    let outcomes = |name: &str| {
        let file = compiled.account.files.iter().find(|file| file.file == name);
        file.unwrap().lines.clone()
    };

    assert_eq!(outcomes("own.imp"), [LineOutcome::SwitchedOff]);
    assert_eq!(outcomes("own.hdb"), [LineOutcome::Compiled]);
}

#[test]
fn false_positive_hashes_go_to_the_trust_table() {
    let text = format!("{}:19:Trusted.Sample\n", md5_hex(SAMPLE));
    let compiled = compile_files(&[("local.fp", text.as_bytes())]).unwrap();

    assert!(
        found(
            &compiled.image,
            key(HashPurpose::WholeObjectTrust, DigestAlgorithm::Md5),
            19,
            &md5_hex(SAMPLE)
        )
        .is_some()
    );
    assert_eq!(
        found(
            &compiled.image,
            whole_object(DigestAlgorithm::Md5),
            19,
            &md5_hex(SAMPLE)
        ),
        None
    );
}

#[test]
fn potentially_unwanted_files_compile_into_their_own_category() {
    let text = format!("{}:19:PUA.Test.Sample\n", md5_hex(SAMPLE));
    let compiled = compile_files(&[("local.hdu", text.as_bytes())]).unwrap();
    let image = Image::open(&compiled.image).unwrap();
    let partition = image
        .hash_partition(PartitionKey {
            category: Category::PotentiallyUnwanted,
            ..whole_object(DigestAlgorithm::Md5)
        })
        .unwrap();

    let name = partition
        .lookup_exact_size(19, &Md5::digest(SAMPLE))
        .unwrap()
        .unwrap();

    assert_eq!(
        image.signature_name(name).unwrap().indicator,
        Indicator::PotentiallyUnwanted
    );
}

#[test]
fn a_name_is_cut_before_its_trailer_and_comments_are_accounted() {
    let text = format!("# a comment\n{}:19:Cut.Here (Clam) rest\n", md5_hex(SAMPLE));
    let compiled = compile_files(&[("local.hdb", text.as_bytes())]).unwrap();

    assert_eq!(
        found(
            &compiled.image,
            whole_object(DigestAlgorithm::Md5),
            19,
            &md5_hex(SAMPLE)
        ),
        Some("Cut.Here.UNOFFICIAL".to_owned())
    );
    assert_eq!(
        compiled.account.files[0].lines,
        [LineOutcome::Comment, LineOutcome::Compiled]
    );
}

#[test]
fn lines_outside_the_functionality_level_are_left_out() {
    let digest = md5_hex(SAMPLE);
    let text = format!(
        "{digest}:19:Too.New:999\n{digest}:19:Too.Old:1:100\n{digest}:19:Text.Maximum:1:abc\n{digest}:19:In.Range:73:300\n"
    );
    let compiled = compile_files(&[("local.hdb", text.as_bytes())]).unwrap();

    assert_eq!(
        compiled.account.files[0].lines,
        [
            LineOutcome::OutsideFunctionalityLevel,
            LineOutcome::OutsideFunctionalityLevel,
            LineOutcome::OutsideFunctionalityLevel,
            LineOutcome::Compiled
        ]
    );
}

#[test]
fn a_hash_for_any_size_needs_level_seventy_three() {
    let digest = md5_hex(SAMPLE);
    let with_level = format!("{digest}:*:Any.Size:73\n");
    let compiled = compile_files(&[("local.hdb", with_level.as_bytes())]).unwrap();
    assert_eq!(
        found(
            &compiled.image,
            whole_object(DigestAlgorithm::Md5),
            12_345,
            &digest
        ),
        Some("Any.Size.UNOFFICIAL".to_owned())
    );

    for refused in [
        format!("{digest}:*:Any.Size\n"),
        format!("{digest}:*:Any.Size:72\n"),
    ] {
        assert!(matches!(
            compile_files(&[("local.hdb", refused.as_bytes())]),
            Err(DatabaseError::MalformedLine { line: 1, .. })
        ));
    }
}

#[test]
fn a_malformed_hash_line_fails_the_whole_compile() {
    let digest = md5_hex(SAMPLE);
    let malformed = [
        format!("{digest}:19:Fine\n\n{digest}:19:After.Blank\n"),
        "junk\n".to_owned(),
        format!("{digest}0:19:Long.Hash\n"),
        format!("{}z:19:Not.Hex\n", &digest[..31]),
        format!("{digest}:0:Size.Zero\n"),
        format!("{digest}:4294967295:Size.Too.Large\n"),
        format!("{digest}:19:\n"),
        format!("{digest}:19:Six:1:2:3\n"),
    ];
    for text in malformed {
        assert!(
            matches!(
                compile_files(&[("local.hdb", text.as_bytes())]),
                Err(DatabaseError::MalformedLine { .. })
            ),
            "{text}"
        );
    }
    assert!(matches!(
        compile_files(&[("local.hdb", b"")]),
        Err(DatabaseError::EmptyHashFile { .. })
    ));
}

#[test]
fn sizes_with_a_leading_space_or_plus_are_read() {
    let digest = md5_hex(SAMPLE);
    let text = format!("{digest}:+19:Plus\n{}: 7:Space\n", md5_hex(b"seven"));
    let compiled = compile_files(&[("local.hdb", text.as_bytes())]).unwrap();

    assert_eq!(
        found(
            &compiled.image,
            whole_object(DigestAlgorithm::Md5),
            19,
            &digest
        ),
        Some("Plus.UNOFFICIAL".to_owned())
    );
}

#[test]
fn an_ignore_list_drops_a_signature_by_its_whole_name_loaded_after_it() {
    let digest = md5_hex(SAMPLE);
    let signatures = format!(
        "{digest}:19:Win.Test.Foo-1\n{}:7:Win.Test.Kept\n",
        md5_hex(b"seven")
    );
    let compiled = compile_files(&[
        ("a.hdb", signatures.as_bytes()),
        ("z.ign2", b"Win.Test.Foo-1\nFoo\nWin.Test\n"),
    ])
    .unwrap();

    let hashes = compiled
        .account
        .files
        .iter()
        .find(|file| file.file == "a.hdb")
        .unwrap();
    assert_eq!(hashes.lines, [LineOutcome::Ignored, LineOutcome::Compiled]);
}

#[test]
fn an_ignore_entry_with_a_digest_needs_the_digest_of_the_line() {
    let line = format!("{}:19:Win.Test.Foo-1", md5_hex(SAMPLE));
    let ignore = format!("Win.Test.Foo-1:{}\n", md5_hex(line.as_bytes()));
    let wrong = format!(
        "Win.Test.Foo-1:{}\n",
        md5_hex(format!("{line}\n").as_bytes())
    );
    let text = format!("{line}\r\n");

    let ignored =
        compile_files(&[("a.hdb", text.as_bytes()), ("a.ign2", ignore.as_bytes())]).unwrap();
    let kept = compile_files(&[("a.hdb", text.as_bytes()), ("a.ign2", wrong.as_bytes())]).unwrap();

    let outcome = |compiled: &Compiled| {
        compiled
            .account
            .files
            .iter()
            .find(|file| file.file == "a.hdb")
            .unwrap()
            .lines
            .clone()
    };
    assert_eq!(outcome(&ignored), [LineOutcome::Ignored]);
    assert_eq!(outcome(&kept), [LineOutcome::Compiled]);
}

#[test]
fn of_two_entries_with_one_key_the_later_loaded_name_is_kept_for_lookup() {
    let digest = md5_hex(SAMPLE);
    let first = format!("{digest}:19:Dup.A\n");
    let second = format!("{digest}:19:Dup.B\n");
    let compiled =
        compile_files(&[("b.hdb", second.as_bytes()), ("a.hdb", first.as_bytes())]).unwrap();

    assert_eq!(
        found(
            &compiled.image,
            whole_object(DigestAlgorithm::Md5),
            19,
            &digest
        ),
        Some("Dup.B.UNOFFICIAL".to_owned())
    );
}

#[test]
fn files_that_are_not_databases_are_listed_and_other_kinds_are_not_yet_compiled() {
    let compiled = compile_files(&[
        (".bashrc", b"export A=1\n"),
        ("daily-1.cvd.sign", b"signature"),
        (
            "local.yara",
            b"rule One { condition: true }\nrule Two { condition: true }\n",
        ),
    ])
    .unwrap();

    assert_eq!(
        compiled.account.not_databases,
        [".bashrc", "daily-1.cvd.sign"]
    );
    assert_eq!(
        compiled.account.files[0].lines,
        [LineOutcome::NotYetCompiled, LineOutcome::NotYetCompiled]
    );
}

fn tar_member(name: &str, contents: &[u8]) -> Vec<u8> {
    let mut header = [0u8; 512];
    header[..name.len()].copy_from_slice(name.as_bytes());
    let size = format!("{:011o}\0", contents.len());
    header[124..136].copy_from_slice(size.as_bytes());
    let mut member = header.to_vec();
    member.extend_from_slice(contents);
    member.resize(member.len().next_multiple_of(512), 0);
    member
}

fn container(stem: &str, members: &[(&str, Vec<u8>)], compress: bool) -> Vec<u8> {
    container_signed_with(stem, members, compress, "", "sig")
}

fn unsigned_container(stem: &str, members: &[(&str, Vec<u8>)], compress: bool) -> Vec<u8> {
    container_signed_with(stem, members, compress, "unsigned", "sig")
}

fn container_signed_with(
    stem: &str,
    members: &[(&str, Vec<u8>)],
    compress: bool,
    index_signature: &str,
    header_signature: &str,
) -> Vec<u8> {
    let mut listed = String::new();
    for (name, contents) in members {
        listed.push_str(&format!(
            "{name}:{}:{}\n",
            contents.len(),
            sha256_hex(contents)
        ));
    }
    if index_signature.is_empty() {
        listed.push_str("DSIG:unverified\n");
    }
    container_listing(&listed, stem, members, compress, header_signature)
}

fn container_listing(
    listed: &str,
    stem: &str,
    members: &[(&str, Vec<u8>)],
    compress: bool,
    header_signature: &str,
) -> Vec<u8> {
    let fields = |md5: &str| {
        format!(
            "ClamAV-VDB:01 Jan 2026 00-00 +0000:42:2:90:{md5}:{header_signature}:builder:1700000000"
        )
    };
    let info = format!("{}\n{listed}", fields("X"));
    let mut tar = tar_member("COPYING", b"licence text\nsecond line\n");
    tar.extend(tar_member(&format!("{stem}.info"), info.as_bytes()));
    for (name, contents) in members {
        tar.extend(tar_member(name, contents));
    }
    let payload = if compress {
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(&tar).unwrap();
        encoder.finish().unwrap()
    } else {
        tar
    };
    let mut header = fields(&md5_hex(&payload)).into_bytes();
    header.resize(512, b' ');
    header.extend(payload);
    header
}

#[test]
fn a_container_whose_build_time_no_signature_covers_records_none() {
    let line = format!("{}:19:Official.Sample\n", md5_hex(SAMPLE)).into_bytes();
    let cud = unsigned_container("daily", &[("daily.hdb", line)], true);
    let compiled = compile_files(&[("daily.cud", &cud)]).unwrap();
    let image = Image::open(&compiled.image).unwrap();

    let databases = image.databases().unwrap();
    assert_eq!(databases[0].provenance, Provenance::UnsignedContainer);
    assert_eq!(
        databases[0].built, None,
        "a build time in the header and the index, with no signature over either, is not recorded"
    );
    assert_eq!(image.newest_signed_database_build_time().unwrap(), None);
}

fn gzip_stream(contents: &[u8]) -> Vec<u8> {
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(contents).unwrap();
    encoder.finish().unwrap()
}

#[test]
fn an_unsigned_container_loads_whole_from_an_ordinary_tar_and_from_several_gzip_streams() {
    let members: Vec<(&str, Vec<u8>)> = ["first", "second", "third"]
        .iter()
        .zip(["a.hdb", "b.hdb", "c.hdb"])
        .map(|(sample, file)| {
            let line = format!(
                "{}:{}:Own.{sample}\n",
                md5_hex(sample.as_bytes()),
                sample.len()
            );
            (file, line.into_bytes())
        })
        .collect();
    let plain = unsigned_container("own", &members, false);
    let (header, tar) = plain.split_at(512);
    let without_a_licence = &tar[1024..];
    assert!(tar.starts_with(b"COPYING") && without_a_licence.starts_with(b"own.info"));
    let streams = |pieces: Vec<&[u8]>| {
        pieces
            .into_iter()
            .flat_map(gzip_stream)
            .collect::<Vec<u8>>()
    };
    for (form, payload) in [
        ("a tar that starts with its licence", tar.to_vec()),
        (
            "a tar that starts with another member",
            without_a_licence.to_vec(),
        ),
        (
            "streams split at each member",
            streams(tar.chunks(1024).collect()),
        ),
        (
            "streams split anywhere",
            streams(without_a_licence.chunks(700).collect()),
        ),
        (
            "an empty stream between two",
            streams(vec![&tar[..700], b"", &tar[700..]]),
        ),
    ] {
        let compiled = compile_files(&[("own.cud", &[header, &payload].concat())]).unwrap();
        for sample in ["first", "second", "third"] {
            assert_eq!(
                found(
                    &compiled.image,
                    whole_object(DigestAlgorithm::Md5),
                    u32::try_from(sample.len()).unwrap(),
                    &md5_hex(sample.as_bytes())
                ),
                Some(format!("Own.{sample}.UNOFFICIAL")),
                "{form}: {sample}"
            );
        }
    }
}

#[test]
fn an_unsigned_container_compiles_its_members_under_their_unofficial_names() {
    let line = format!("{}:19:Official.Sample\n", md5_hex(SAMPLE)).into_bytes();
    for compress in [true, false] {
        let cud = unsigned_container("daily", &[("daily.hdb", line.clone())], compress);
        let compiled = compile_files(&[("daily.cud", &cud)]).unwrap();
        let image = Image::open(&compiled.image).unwrap();

        assert_eq!(
            found(
                &compiled.image,
                whole_object(DigestAlgorithm::Md5),
                19,
                &md5_hex(SAMPLE)
            ),
            Some("Official.Sample.UNOFFICIAL".to_owned())
        );
        let databases = image.databases().unwrap();
        assert_eq!(databases[0].name, "daily");
        assert_eq!(databases[0].version, 42);
        assert_eq!(databases[0].provenance, Provenance::UnsignedContainer);
        let members: Vec<(Option<&str>, &[LineOutcome])> = compiled
            .account
            .files
            .iter()
            .map(|file| (file.member.as_deref(), file.lines.as_slice()))
            .collect();
        assert_eq!(
            members,
            [
                (Some("COPYING"), &[LineOutcome::NotASignature; 2][..]),
                (Some("daily.info"), &[LineOutcome::NotASignature; 2][..]),
                (Some("daily.hdb"), &[LineOutcome::Compiled][..]),
            ]
        );
    }
}

#[test]
fn an_ioc_file_in_an_unsigned_container_loads_as_one_beside_it_does() {
    let digest = md5_hex(SAMPLE);
    let document = format!(
        "<ioc><Indicator><IndicatorItem><Content type=\"md5\">{digest}</Content></IndicatorItem></Indicator></ioc>"
    );
    let cud = unsigned_container(
        "daily",
        &[("daily.ioc", document.clone().into_bytes())],
        true,
    );
    for files in [
        [("daily.cud", cud.as_slice())],
        [("daily.ioc", document.as_bytes())],
    ] {
        let compiled = compile_files(&files).unwrap();

        assert_eq!(
            found(
                &compiled.image,
                whole_object(DigestAlgorithm::Md5),
                19,
                &digest
            ),
            Some(format!("daily.ioc.{digest}.UNOFFICIAL"))
        );
    }
}

#[test]
fn a_container_whose_payload_or_member_was_changed_is_refused() {
    let line = format!("{}:19:Official.Sample\n", md5_hex(SAMPLE)).into_bytes();
    let mut changed_payload = container("daily", &[("daily.hdb", line.clone())], true);
    let last = changed_payload.len() - 1;
    changed_payload[last] ^= 1;
    assert!(matches!(
        compile_files(&[("daily.cvd", &changed_payload)]),
        Err(DatabaseError::Container { .. })
    ));

    let mut changed_member = unsigned_container("daily", &[("daily.hdb", line)], false);
    let position = changed_member
        .windows(15)
        .position(|window| window == b"Official.Sample")
        .unwrap();
    changed_member[position] = b'X';
    let payload_md5 = md5_hex(&changed_member[512..]);
    let header = String::from_utf8(changed_member[..512].to_vec()).unwrap();
    let old_md5 = header.split(':').nth(5).unwrap().to_owned();
    changed_member[..512].copy_from_slice(header.replace(&old_md5, &payload_md5).as_bytes());
    assert!(matches!(
        compile_files(&[("daily.cud", &changed_member)]),
        Err(DatabaseError::Container {
            reason: ContainerError::MemberDisagreesWithIndex { .. },
            ..
        })
    ));
}

#[test]
fn a_member_s_size_in_the_index_is_its_lowest_32_bits_as_every_whole_number_is() {
    let line = format!("{}:19:Official.Sample\n", md5_hex(SAMPLE)).into_bytes();
    let length = u64::try_from(line.len()).unwrap();
    let listing = |size: u64| {
        let listed = format!("daily.hdb:{size}:{}\n", sha256_hex(&line));
        let members = [("daily.hdb", line.clone())];
        let cud = container_listing(&listed, "daily", &members, false, "sig");
        compile_files(&[("daily.cud", &cud)])
    };

    assert!(listing(length).is_ok());
    assert!(listing(length + (1 << 32)).is_ok());
    assert!(matches!(
        listing(length + 1),
        Err(DatabaseError::Container {
            reason: ContainerError::MemberDisagreesWithIndex { .. },
            ..
        })
    ));
}

#[test]
fn a_signed_container_whose_signatures_do_not_verify_is_refused() {
    let line = format!("{}:19:Official.Sample\n", md5_hex(SAMPLE)).into_bytes();
    let members = [("daily.hdb", line)];
    let refused = |name: &str, contents: &[u8]| match compile_files(&[(name, contents)]) {
        Err(DatabaseError::Container { reason, .. }) => reason,
        other => panic!(
            "expected the container to be refused, got {:?}",
            other.map(|_| ())
        ),
    };
    assert_eq!(
        refused("daily.cvd", &container("daily", &members, true)),
        ContainerError::HeaderSignatureDoesNotVerify
    );
    assert_eq!(
        refused(
            "daily.cvd",
            &container_signed_with("daily", &members, true, "", "")
        ),
        ContainerError::HeaderSignatureMissing
    );
    assert_eq!(
        refused("daily.cld", &container("daily", &members, true)),
        ContainerError::IndexSignatureDoesNotVerify
    );
    assert_eq!(
        refused(
            "daily.cld",
            &container_signed_with("daily", &members, true, "unsigned", "sig")
        ),
        ContainerError::IndexUnsigned
    );
    let mut with_detached = container("daily", &members, true);
    with_detached.truncate(with_detached.len());
    for left_out in [
        &b"#clamsign-2.0\n230::pkcs7-pem:MAA=\n"[..],
        b"#clamsign-1.0\n230:233:pkcs7-pem:MAA=\n",
        b"#clamsign-1.0\n230::another-form:MAA=\n",
    ] {
        assert_eq!(
            refused_with_signature(&with_detached, left_out),
            ContainerError::HeaderSignatureDoesNotVerify
        );
    }
    assert_eq!(
        refused_with_signature(&with_detached, b"#clamsign-1.0\n230::pkcs7-pem:MAA=\n"),
        ContainerError::DetachedSignatureInvalid(
            DetachedSignatureInvalid::SignatureOrCertificateDateUnreadable
        )
    );
}

fn refused_with_signature(cvd: &[u8], detached: &[u8]) -> ContainerError {
    match compile_files(&[("daily.cvd", cvd), ("daily-42.cvd.sign", detached)]) {
        Err(DatabaseError::Container { reason, .. }) => reason,
        other => panic!(
            "expected the container to be refused, got {:?}",
            other.map(|_| ())
        ),
    }
}

#[test]
fn an_ignore_list_inside_a_container_applies_to_containers_loaded_after_it() {
    let digest = md5_hex(SAMPLE);
    let main_line = format!(
        "{digest}:19:Main.Ignored\n{}:7:Main.Kept\n",
        md5_hex(b"seven")
    )
    .into_bytes();
    let main = unsigned_container("main", &[("main.hdb", main_line)], true);
    let daily = unsigned_container("daily", &[("daily.ign2", b"Main.Ignored\n".to_vec())], true);

    let compiled = compile_files(&[("daily.cud", &daily), ("main.cud", &main)]).unwrap();

    let hashes = compiled
        .account
        .files
        .iter()
        .find(|file| file.member.as_deref() == Some("main.hdb"))
        .unwrap();
    assert_eq!(hashes.lines, [LineOutcome::Ignored, LineOutcome::Compiled]);
}

#[test]
fn a_false_positive_whose_name_is_not_text_still_trusts() {
    let line = [
        format!("{}:19:Fine.N", md5_hex(SAMPLE)).as_bytes(),
        b"\xe4me\n",
    ]
    .concat();
    let compiled = compile_files(&[("local.fp", &line)]).unwrap();

    assert_eq!(compiled.account.files[0].lines, [LineOutcome::Compiled]);
    assert!(
        found(
            &compiled.image,
            key(HashPurpose::WholeObjectTrust, DigestAlgorithm::Md5),
            19,
            &md5_hex(SAMPLE)
        )
        .is_some()
    );
}

#[test]
fn a_malformed_container_line_fails_the_compile_even_when_its_name_is_not_text() {
    for field in [
        &b"Own.N\xe4me:CL_TYPE_NOTHING:*:a.txt:*:*:*:*:*:*\n"[..],
        b"Own.N\xe4me:CL_TYPE_ZIP:*:a.txt:*:*:2:*:*:*\n",
        b"Own.N\xe4me:CL_TYPE_ZIP:x:a.txt:*:*:*:*:*:*\n",
        b"Own.N\xe4me:CL_TYPE_ZIP:*:(a:*:*:*:*:*:*\n",
    ] {
        assert!(
            matches!(
                compile_files(&[("local.cdb", field)]),
                Err(DatabaseError::MalformedContainerLine { line: 1, .. })
            ),
            "{}",
            field.escape_ascii()
        );
    }
}

fn window_overlap(files: &[(&str, &[u8])]) -> u32 {
    let compiled = compile_files(files).unwrap();
    Image::open(&compiled.image)
        .unwrap()
        .pattern_group(SignatureGroup(0))
        .unwrap()
        .unwrap()
        .report_windows()
        .unwrap()
        .overlap
}

#[test]
fn a_signature_that_never_reports_still_lengthens_the_overlap_of_the_windows() {
    let short = ("short.ndb", &b"Own.Short:0:*:4142434445\n"[..]);
    let long = "41".repeat(300);
    let extended = [b"Own.N\xe4me:0:*:", long.as_bytes(), b"\n"].concat();
    let logical = [
        b"Own.N\xe4me;Engine:81-255,Target:0;0;",
        long.as_bytes(),
        b"\n",
    ]
    .concat();
    let alone = window_overlap(&[short]);

    for (file, contents) in [("long.ndb", &extended), ("long.ldb", &logical)] {
        assert!(
            window_overlap(&[short, (file, contents)]) >= alone + 200,
            "{file}"
        );
    }
}

#[test]
fn rules_that_hold_only_comments_leave_nothing_out() {
    for (rules, left_out) in [
        (&b""[..], false),
        (b"\n  \n", false),
        (b"// nothing here", false),
        (b"/* one\n * rule { } */ // two\n\n/**/\n", false),
        (b"/* rule One { condition: true }\n", true),
        (b"// one\nrule One { condition: true }\n", true),
        (b"/* one */ rule One { condition: true }\n", true),
        (b"/", true),
        (b"import \"pe\"\n", true),
    ] {
        let compiled = compile_files(&[("own.yara", rules)]).unwrap();
        assert_eq!(
            !compiled.account.signatures_left_out().is_empty(),
            left_out,
            "{}",
            rules.escape_ascii()
        );
    }
}

#[test]
fn hashes_a_false_positive_cancels_are_no_signature_and_any_other_is() {
    let digest = md5_hex(SAMPLE);
    let sized = format!("{digest}:19:Own.Hash\n");
    let any_size = format!("{digest}:*:Own.Hash:73\n");
    let another = format!("{}:19:Own.Other\n", md5_hex(b"another"));
    let section = format!("19:{digest}:Own.Section\n");
    let trusted_at_any_size = format!("{digest}:*:Fine:73\n");
    for (file, hashes, trusted, holds) in [
        ("own.hdb", &sized, &sized, false),
        ("own.hdu", &sized, &sized, false),
        ("own.hdb", &sized, &trusted_at_any_size, false),
        ("own.hdb", &any_size, &trusted_at_any_size, false),
        ("own.hdb", &any_size, &sized, true),
        ("own.hdb", &another, &sized, true),
        ("own.mdb", &section, &sized, true),
    ] {
        let compiled =
            compile_files(&[(file, hashes.as_bytes()), ("own.fp", trusted.as_bytes())]).unwrap();
        assert_eq!(
            Image::open(&compiled.image)
                .unwrap()
                .holds_a_signature()
                .unwrap(),
            holds,
            "{file}, holding a signature: {holds}"
        );
    }
}

#[test]
fn an_empty_file_of_a_kind_the_format_refuses_empty_fails_the_compile() {
    for extension in [
        "hdb", "mdb", "imp", "fp", "db", "ndb", "ndu", "sdb", "ldb", "ldu", "cdb", "zmd", "rmd",
    ] {
        let file = format!("own.{extension}");
        assert!(
            matches!(
                compile_files(&[(&file, b"")]),
                Err(DatabaseError::EmptyDatabaseFile { .. } | DatabaseError::EmptyHashFile { .. })
            ),
            "{file}"
        );
    }
}

#[test]
fn a_normalised_text_has_a_hash_of_its_own_where_a_body_for_text_is_placed_before_the_end() {
    use NormalisedTextTrusted::{
        ByItsOwnHashToo, ByItsOwnHashTooWhereUnwantedSignaturesAreMatched, WithItsTextAlone,
    };
    for (files, trusted) in [
        (
            &[("own.ndb", &b"Own.A:7:*:41424344\n"[..])][..],
            WithItsTextAlone,
        ),
        (&[("own.ndb", b"Own.A:7:4,9:41424344\n")], WithItsTextAlone),
        (
            &[("own.ndb", b"Own.A:0:EOF-9:41424344\n")],
            WithItsTextAlone,
        ),
        (&[("own.ndb", b"Own.A:7:$1:41424344\n")], WithItsTextAlone),
        (&[("own.ndb", b"Own.A:7:EOF-9:41424344\n")], ByItsOwnHashToo),
        (
            &[("own.ndb", b"Own.\xff:7:EOF-9:41424344\n")],
            ByItsOwnHashToo,
        ),
        (
            &[(
                "own.ldb",
                b"Own.A;Engine:51-255,Target:7;0;EOF-9:41424344\n",
            )],
            ByItsOwnHashToo,
        ),
        (
            &[(
                "own.ldb",
                b"Own.\xff;Engine:51-255,Target:7;0;EOF-9:41424344\n",
            )],
            ByItsOwnHashToo,
        ),
        (
            &[("own.ldb", b"Own.A;Engine:51-255,Target:7;0;41424344\n")],
            WithItsTextAlone,
        ),
        (
            &[("own.ndu", b"Own.A:7:EOF-9:41424344\n")],
            ByItsOwnHashTooWhereUnwantedSignaturesAreMatched,
        ),
        (
            &[
                (
                    "own.ldu",
                    b"Own.A;Engine:51-255,Target:7;0;EOF-9:41424344\n",
                ),
                ("own.ndb", b"Own.B:7:EOF-9:41424344\n"),
                ("own.ndu", b"Own.C:7:EOF-9:41424344\n"),
            ],
            ByItsOwnHashToo,
        ),
        (
            &[
                ("own.ign2", b"Own.A\n"),
                ("own.ndb", b"Own.A:7:EOF-9:41424344\n"),
            ],
            WithItsTextAlone,
        ),
    ] {
        let compiled = compile_files(files).unwrap();
        let text = Image::open(&compiled.image)
            .unwrap()
            .object_kinds()
            .unwrap()
            .unwrap()
            .text_normalisation()
            .unwrap();
        assert_eq!(text.trusted, trusted, "{files:?}");
    }
}

#[test]
fn an_sdb_file_of_signatures_has_pages_matched_as_written_also_where_none_ever_reports() {
    for (lines, outcome, changes_pages) in [
        (
            &b"Own.\xff:0:*:41424344\n"[..],
            LineOutcome::NeverReports,
            true,
        ),
        (
            b"Own.Macro:0:$1:41424344\n",
            LineOutcome::NeverReports,
            true,
        ),
        (
            b"Own.Boundary:0:*:41424344(B){1-3}45464748\n",
            LineOutcome::Compiled,
            true,
        ),
        (b"# a comment\n", LineOutcome::Comment, false),
    ] {
        let compiled = compile_files(&[("own.sdb", lines)]).unwrap();
        assert_eq!(compiled.account.files[0].lines, [outcome], "{lines:?}");
        let pages_as_written = Image::open(&compiled.image)
            .unwrap()
            .object_kinds()
            .unwrap()
            .unwrap()
            .text_normalisation()
            .unwrap()
            .of_texts_found_to_be_pages;
        assert_eq!(pages_as_written, changes_pages, "{lines:?}");
    }
}

#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::io::Write as _;

use debar_clamav_update_rules::{
    CertificateDatesRule, SignedIndexError, SignedIndexLine, TAR_BLOCK, VerificationError,
    signed_index_line, verify_whole_database,
};
use flate2::Compression;
use flate2::write::GzEncoder;

const INDEX_LINE: &[u8] = b"ClamAV-VDB:01 Jan 2026 00-00 +0000:28200:10:90:x:y:builder:1790000000";

fn tar_member(name: &str, contents: &[u8]) -> Vec<u8> {
    let mut header = vec![0u8; TAR_BLOCK];
    header[..name.len()].copy_from_slice(name.as_bytes());
    let size = format!("{:011o}\0", contents.len());
    header[124..136].copy_from_slice(size.as_bytes());
    header[156] = b'0';
    let mut member = header;
    member.extend_from_slice(contents);
    member.resize(member.len().next_multiple_of(TAR_BLOCK), 0);
    member
}

fn tar(members: &[(&str, &[u8])]) -> Vec<u8> {
    let mut tar: Vec<u8> = members
        .iter()
        .flat_map(|(name, contents)| tar_member(name, contents))
        .collect();
    tar.extend_from_slice(&[0u8; 2 * TAR_BLOCK]);
    tar
}

fn gzip(bytes: &[u8]) -> Vec<u8> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
    encoder.write_all(bytes).unwrap();
    encoder.finish().unwrap()
}

fn index_contents(first_line: &[u8]) -> Vec<u8> {
    let mut contents = first_line.to_vec();
    contents.extend_from_slice(b"\nmain.ndb:10:abcd\nDSIG:xyz\n");
    contents
}

#[test]
fn the_first_line_of_the_first_index_member_gives_the_version_and_signed_time() {
    let payload = gzip(&tar(&[
        ("COPYING", b"licence text"),
        ("daily.ndb", &[b'x'; 3000]),
        ("daily.info", &index_contents(INDEX_LINE)),
        ("other.info", &index_contents(b"ClamAV-VDB:x:1:1:1:x:y:z:1")),
    ]));

    assert_eq!(
        signed_index_line(&payload),
        Ok(SignedIndexLine {
            database: "daily".to_owned(),
            version: Some(28_200),
            build_seconds: Some(1_790_000_000),
        })
    );
}

#[test]
fn a_payload_that_is_a_plain_tar_is_read_without_decompressing() {
    let payload = tar(&[
        ("COPYING", b"licence text"),
        ("daily.info", &index_contents(INDEX_LINE)),
    ]);

    assert_eq!(signed_index_line(&payload).unwrap().version, Some(28_200));
}

#[test]
fn an_index_line_without_a_build_time_gives_no_signed_time() {
    let payload = gzip(&tar(&[(
        "main.info",
        &index_contents(b"ClamAV-VDB:01 Jan 2026:63:10:90:x:y:builder"),
    )]));

    assert_eq!(
        signed_index_line(&payload),
        Ok(SignedIndexLine {
            database: "main".to_owned(),
            version: Some(63),
            build_seconds: None,
        })
    );
}

#[test]
fn a_payload_without_an_index_member_is_refused() {
    let payload = gzip(&tar(&[("daily.ndb", b"line")]));

    assert_eq!(
        signed_index_line(&payload),
        Err(SignedIndexError::IndexMissing)
    );
}

#[test]
fn an_index_first_line_longer_than_a_header_is_refused() {
    let long_line = vec![b'9'; TAR_BLOCK * 2];
    let payload = gzip(&tar(&[("daily.info", &index_contents(&long_line))]));

    assert_eq!(
        signed_index_line(&payload),
        Err(SignedIndexError::IndexLineTooLong)
    );
}

#[test]
fn a_member_cut_short_is_refused() {
    let mut cut = tar_member("daily.ndb", &[b'x'; 3000]);
    cut.truncate(TAR_BLOCK + 100);

    assert_eq!(
        signed_index_line(&gzip(&cut)),
        Err(SignedIndexError::TarMemberTruncated {
            member: "daily.ndb".to_owned(),
        })
    );
}

#[test]
fn a_payload_that_is_not_gzip_is_refused() {
    assert!(matches!(
        signed_index_line(b"\x1f\x8bnot really gzip"),
        Err(SignedIndexError::PayloadNotGzip(_))
    ));
}

#[test]
fn a_whole_database_whose_header_carries_no_signature_is_not_taken() {
    let mut header = b"ClamAV-VDB:01 Jan 2026:28200:10:90:x::builder:1790000000".to_vec();
    header.resize(512, b' ');
    header.extend(gzip(&tar(&[("daily.info", &index_contents(INDEX_LINE))])));

    assert!(matches!(
        verify_whole_database(
            "daily.cvd",
            &header,
            None,
            CertificateDatesRule::NO_CERTIFICATE_IS_VALID
        ),
        Err(VerificationError::NotSigned { .. })
    ));
}

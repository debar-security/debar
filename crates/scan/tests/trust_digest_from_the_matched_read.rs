#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]

#[path = "modules/test_container.rs"]
#[allow(dead_code)]
mod test_container;

use std::cell::Cell;

use debar_image::{
    Category, Digest, HashPurpose, HashSignature, HashedSize, Image, Indicator, ReportWindows,
};
use debar_platform::input::InputError;
use debar_scan::{
    FormatModules, ObjectBytes, ScanReport, ScanSettings, Unobserved, Verdict, scan_with_modules,
};
use test_container::{GENERIC, add_body, test_container_image_builder};

const DETECTED_BODY: &[u8] = b"DETECTEDTHROUGHOUT";
const DETECTION: &str = "Test.Throughout";
const FILE_LENGTH: usize = 4 << 20;
const MOST_READ_TO_TYPE_IT: usize = 4096;

struct BytesCounted<'b> {
    bytes: &'b [u8],
    bytes_read: Cell<u64>,
}

impl ObjectBytes for BytesCounted<'_> {
    fn length(&self) -> u64 {
        ObjectBytes::length(self.bytes)
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.bytes_read
            .set(self.bytes_read.get() + u64::try_from(into.len()).unwrap());
        self.bytes.read_at(offset, into)
    }
}

fn detected_throughout() -> Vec<u8> {
    let mut file = Vec::with_capacity(FILE_LENGTH);
    while file.len() < FILE_LENGTH {
        file.extend_from_slice(b"plain text before the body ");
        file.extend_from_slice(DETECTED_BODY);
    }
    file.truncate(FILE_LENGTH);
    file
}

fn scanned_listing_digests_of_its_size(file: &BytesCounted<'_>) -> ScanReport {
    let mut builder = test_container_image_builder().unwrap();
    add_body(&mut builder, DETECTION, DETECTED_BODY).unwrap();
    builder.set_report_windows(
        GENERIC,
        ReportWindows {
            length: 64 * 1024,
            overlap: 0,
        },
    );
    for (purpose, digest) in [
        (HashPurpose::WholeObjectDetection, Digest::Md5([0; 16])),
        (HashPurpose::WholeObjectTrust, Digest::Sha256([0; 32])),
    ] {
        builder
            .add_hash_signature(&HashSignature {
                purpose,
                category: Category::Malware,
                size: HashedSize::Exactly(u32::try_from(FILE_LENGTH).unwrap()),
                digest,
                name: "Test.OfTheSameSize",
                indicator: Indicator::Strong,
            })
            .unwrap();
    }
    let image = builder.finish().unwrap();
    let image = Image::open(&image).unwrap();
    scan_with_modules(
        &image,
        file,
        &ScanSettings::default(),
        FormatModules::new(&[]),
        &mut Unobserved,
    )
}

#[test]
fn a_detection_s_trust_is_tested_on_the_digest_of_the_read_it_was_matched_on() {
    let bytes = detected_throughout();
    let file = BytesCounted {
        bytes: &bytes,
        bytes_read: Cell::new(0),
    };

    let report = scanned_listing_digests_of_its_size(&file);

    assert_eq!(report.verdict, Verdict::StrongIndicator);
    assert!(
        file.bytes_read.get() < u64::try_from(FILE_LENGTH + MOST_READ_TO_TYPE_IT).unwrap(),
        "the file was read again past the read its detection was matched on: {} bytes of {FILE_LENGTH}",
        file.bytes_read.get()
    );
}

#![forbid(unsafe_code)]

use std::cell::Cell;
use std::rc::Rc;

use debar_formats::{
    Object, PictureFingerprint, PictureFormat, PicturePlanePagesInMemory, WhyNoFingerprint,
    fingerprint_picture,
};
use debar_matching::WorkMeter;
use debar_platform::input::{InputError, ObjectBytes};

const PNG_PAST_THE_REFERENCE_BOUND: [u8; 33] = [
    0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52,
    0x00, 0x00, 0xff, 0xff, 0x00, 0x00, 0xff, 0xff, 0x08, 0x00, 0x00, 0x00, 0x00, 0x93, 0x6e, 0x86,
    0x8c,
];

const UNITS_THE_SOURCE_CHARGES_A_READ: u64 = 1_000_000;

struct SourceChargingItsOwnReads {
    bytes: Vec<u8>,
    work: WorkMeter,
    reads: Cell<u64>,
}

impl ObjectBytes for SourceChargingItsOwnReads {
    fn length(&self) -> u64 {
        u64::try_from(self.bytes.len()).unwrap_or(u64::MAX)
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.work
            .charge_within_the_budget(UNITS_THE_SOURCE_CHARGES_A_READ)?;
        self.reads.set(self.reads.get().saturating_add(1));
        let start = usize::try_from(offset).unwrap_or(usize::MAX);
        let read = self
            .bytes
            .get(start..)
            .and_then(|rest| rest.get(..into.len()))
            .ok_or(InputError::BeyondTheEnd {
                offset,
                wanted: u64::try_from(into.len()).unwrap_or(u64::MAX),
                length: self.length(),
            })?;
        into.copy_from_slice(read);
        Ok(())
    }
}

#[test]
fn what_the_source_of_a_pictures_bytes_charges_for_reading_them_is_charged_to_the_scan() {
    let work = WorkMeter::unlimited();
    let source = Rc::new(SourceChargingItsOwnReads {
        bytes: PNG_PAST_THE_REFERENCE_BOUND.to_vec(),
        work: work.clone(),
        reads: Cell::new(0),
    });
    let bytes: Rc<dyn ObjectBytes> = Rc::<SourceChargingItsOwnReads>::clone(&source);
    let object = Object::kept(bytes, work.clone());
    let outcome = fingerprint_picture(
        &object,
        PictureFormat::Png,
        None,
        &PicturePlanePagesInMemory::default(),
    );
    assert!(
        matches!(
            outcome,
            Ok(PictureFingerprint::NotMade(
                WhyNoFingerprint::BeyondTheReferenceBound
            ))
        ),
        "{outcome:?}"
    );
    let reads = source.reads.get();
    assert!(reads > 0);
    assert!(
        work.spent() >= reads.saturating_mul(UNITS_THE_SOURCE_CHARGES_A_READ),
        "{} units spent over {reads} reads",
        work.spent()
    );
}

#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

#[path = "../../../acceptance/tests/builders/pictures.rs"]
mod pictures;

use std::io::Cursor;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use debar_image_decoding::{PictureFormat, picture_fingerprint};
use debar_platform::threads::{ThreadCount, each_in_parallel};

const TIME_FOR_ANOTHER_TO_REACH_ITS_PAYMENT: Duration = Duration::from_millis(100);

#[test]
fn without_a_size_no_picture_is_begun_while_another_is_decoded() {
    let picture = pictures::study_fixture(pictures::STUDY_PNG);
    let length = u64::try_from(picture.len()).unwrap();
    let one_is_paying = AtomicBool::new(false);
    let two_paid_at_once = AtomicBool::new(false);
    let fingerprints = each_in_parallel(&[(); 2], ThreadCount::new(2).unwrap(), |()| {
        let mut paid = false;
        picture_fingerprint(
            PictureFormat::Png,
            Cursor::new(&picture),
            length,
            None,
            |_| {
                if !paid {
                    paid = true;
                    if one_is_paying.swap(true, Ordering::SeqCst) {
                        two_paid_at_once.store(true, Ordering::SeqCst);
                    }
                    std::thread::sleep(TIME_FOR_ANOTHER_TO_REACH_ITS_PAYMENT);
                    one_is_paying.store(false, Ordering::SeqCst);
                }
                Ok::<(), ()>(())
            },
        )
    })
    .unwrap();
    assert!(fingerprints.iter().all(Result::is_ok));
    assert!(!two_paid_at_once.load(Ordering::SeqCst));
}

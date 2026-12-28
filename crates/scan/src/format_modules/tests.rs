#![allow(clippy::unwrap_used)]

use debar_formats::Object;
use debar_image::ObjectKind;
use debar_matching::WorkMeter;

use super::FormatModules;

const HEADER_BYTES: usize = 36;

fn cabinet_stating(length: u32) -> Vec<u8> {
    let mut cabinet = vec![0; HEADER_BYTES];
    cabinet[..4].copy_from_slice(b"MSCF");
    cabinet[8..12].copy_from_slice(&length.to_le_bytes());
    cabinet[24..30].copy_from_slice(&[3, 1, 1, 0, 1, 0]);
    cabinet
}

#[test]
fn an_object_that_states_more_bytes_than_there_are_is_not_held_whole() {
    const ALL_THERE_ARE: u32 = 100;
    let held = |stated: u32| {
        let mut bytes = cabinet_stating(stated);
        bytes.resize(usize::try_from(ALL_THERE_ARE).unwrap(), 0);
        FormatModules::built_in()
            .holds_all_it_states(
                ObjectKind::MicrosoftCabinet,
                &Object::held(bytes, WorkMeter::unlimited()),
            )
            .unwrap()
    };
    assert_eq!(
        [ALL_THERE_ARE - 1, ALL_THERE_ARE, ALL_THERE_ARE + 1].map(held),
        [
            Some(u64::from(ALL_THERE_ARE - 1)),
            Some(u64::from(ALL_THERE_ARE)),
            None,
        ]
    );
}

use debar_matching::WorkMeter;
use debar_platform::input::{InputError, ObjectBytes as _};

use super::{DrawingRecords, Pieces, drawings_of_a_workbook};
use crate::charged_list::ChargedList;
use crate::held_bytes::BoundedMemory;
use crate::object::Object;

fn record(opcode: u16, declared: u16, data: &[u8]) -> Vec<u8> {
    [&opcode.to_le_bytes()[..], &declared.to_le_bytes(), data].concat()
}

fn drawings_in(records: &[Vec<u8>]) -> Vec<Vec<u8>> {
    let workbook = Object::held(records.concat(), WorkMeter::unlimited());
    drawings_of_a_workbook(&workbook, &BoundedMemory::default())
        .unwrap()
        .unwrap()
        .iter()
        .map(|drawing| {
            let mut bytes = vec![0; usize::try_from(drawing.length()).unwrap()];
            drawing.read_at(0, &mut bytes).unwrap();
            bytes
        })
        .collect()
}

#[test]
fn records_of_one_kind_and_what_continues_them_are_one_drawing() {
    let mut headed = vec![0; 14];
    headed.extend(b"head");
    let drawings = drawings_in(&[
        record(0xeb, 3, b"one"),
        record(0x3c, 3, b"two"),
        record(0x85, 5, b"other"),
        record(0x3c, 4, b"none"),
        record(0x866, 18, &headed),
        record(0x3c, 2, b"er"),
        record(0x866, 18, &headed),
        record(0xeb, 5, b"three"),
    ]);
    assert_eq!(
        drawings,
        [b"onetwothree".to_vec(), b"headerhead".to_vec()],
        "a record of another kind is continued by itself alone"
    );
}

#[test]
fn a_record_cut_short_gives_the_bytes_it_still_holds() {
    assert_eq!(
        drawings_in(&[record(0xec, 3, b"one"), record(0xec, 900, b"cut")]),
        [b"onecut"]
    );
}

#[test]
fn a_read_past_the_last_record_is_refused() {
    let memory = BoundedMemory::default();
    let mut pieces = Pieces {
        listed: ChargedList::within(&memory),
        length: 0,
    };
    assert!(pieces.joined_by(4, 3));
    assert!(pieces.joined_by(0, 0));
    assert!(!pieces.joined_by(4, u64::from(u32::MAX)));
    let drawing = DrawingRecords {
        workbook: Object::held(record(0xec, 3, b"one"), WorkMeter::unlimited()),
        pieces,
    };
    assert_eq!(drawing.length(), 3);
    assert!(matches!(
        drawing.read_at(2, &mut [0; 2]),
        Err(InputError::BeyondTheEnd { .. })
    ));
}

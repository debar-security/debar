#![forbid(unsafe_code)]

use std::collections::BTreeSet;

use debar_matching::{Marking, PlacesMarked};

const PLACES: [u64; 11] = [
    0,
    1,
    63,
    64,
    4095,
    4096,
    4097,
    70_000,
    u64::MAX - 1,
    u64::MAX,
    5,
];

#[test]
fn places_marked_are_told_in_order_each_once() {
    let marked: PlacesMarked = PLACES.into_iter().chain(PLACES).collect();
    let sorted: BTreeSet<u64> = PLACES.into_iter().collect();

    assert_eq!(marked.count(), 11);
    assert_eq!(
        marked.iter().collect::<Vec<_>>(),
        sorted.iter().copied().collect::<Vec<_>>()
    );
    for from in [0, 1, 2, 6, 63, 64, 65, 4096, 4098, 70_000, 70_001, u64::MAX] {
        assert_eq!(
            marked.first_from(from),
            sorted.range(from..).next().copied(),
            "from {from}"
        );
        assert_eq!(
            Ok(marked.count_from(from)),
            u64::try_from(sorted.range(from..).count()),
            "from {from}"
        );
        assert_eq!(marked.contains(from), sorted.contains(&from), "at {from}");
    }
}

#[test]
fn a_place_marks_nothing_where_its_stretch_finds_no_room() {
    let mut marked = PlacesMarked::default();
    let mut left = 2_000u64;
    let mut room_for = |bytes: u64| {
        let fits = bytes <= left;
        if fits {
            left = left.saturating_sub(bytes);
        }
        fits
    };

    assert_eq!(marked.mark_where_held(10, &mut room_for), Marking::Done);
    assert_eq!(marked.mark_where_held(5_000, &mut room_for), Marking::Done);
    assert_eq!(
        marked.mark_where_held(9_000, &mut room_for),
        Marking::FoundNoRoom
    );
    assert_eq!(marked.mark_where_held(4_095, &mut room_for), Marking::Done);

    assert_eq!(marked.iter().collect::<Vec<_>>(), [10, 4_095, 5_000]);
}

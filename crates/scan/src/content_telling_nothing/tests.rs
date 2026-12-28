use debar_image::ObjectKind;

use super::{
    AsItIsRead, CONTENT_TELLING_NOTHING_REMEMBERED_BYTES, ContentTellingNothing, ContentToLookFor,
    MOST_CONTENT_REMEMBERED, WhatItsScanLeft,
};

const READ_AS: AsItIsRead = AsItIsRead {
    length: 100,
    kind: ObjectKind::Zip,
    its_container_gave_the_kind: false,
    is_extra_content: false,
};
const LEFT: WhatItsScanLeft = WhatItsScanLeft {
    levels_scanned_inside: 3,
    members_scanned_where_they_start: false,
};

fn content(read_as: AsItIsRead, number: usize) -> ContentToLookFor {
    let mut sha256 = [0u8; 32];
    sha256[..8].copy_from_slice(&number.to_le_bytes());
    ContentToLookFor { read_as, sha256 }
}

#[test]
fn content_is_known_only_by_the_same_bytes_read_the_same_way() {
    let mut nothing = ContentTellingNothing::default();
    nothing.remember(content(READ_AS, 1), LEFT);

    assert_eq!(nothing.left_by(&content(READ_AS, 1)), Some(LEFT));
    assert!(nothing.holds_any_read_as(READ_AS));
    assert_eq!(nothing.left_by(&content(READ_AS, 2)), None);
    for other in [
        AsItIsRead {
            length: 101,
            ..READ_AS
        },
        AsItIsRead {
            kind: ObjectKind::Rar,
            ..READ_AS
        },
        AsItIsRead {
            its_container_gave_the_kind: true,
            ..READ_AS
        },
        AsItIsRead {
            is_extra_content: true,
            ..READ_AS
        },
    ] {
        assert_eq!(nothing.left_by(&content(other, 1)), None, "{other:?}");
        assert!(!nothing.holds_any_read_as(other), "{other:?}");
    }
}

#[test]
fn only_a_fixed_count_of_contents_is_remembered_and_the_first_ones_stay() {
    let mut nothing = ContentTellingNothing::default();
    for number in 0..=MOST_CONTENT_REMEMBERED {
        nothing.remember(content(READ_AS, number), LEFT);
    }

    assert!(!nothing.has_room());
    assert!(nothing.left_by(&content(READ_AS, 0)).is_some());
    assert!(
        nothing
            .left_by(&content(READ_AS, MOST_CONTENT_REMEMBERED - 1))
            .is_some()
    );
    assert!(
        nothing
            .left_by(&content(READ_AS, MOST_CONTENT_REMEMBERED))
            .is_none()
    );
}

#[test]
fn what_is_remembered_takes_at_most_128_kib() {
    assert_eq!(CONTENT_TELLING_NOTHING_REMEMBERED_BYTES, 128 * 1024);
}

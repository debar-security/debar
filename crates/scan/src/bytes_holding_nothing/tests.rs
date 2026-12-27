use debar_image::ObjectKind;

use super::{
    AsASignatureSeesThem, BytesHoldingNothing, MOST_BYTES_REMEMBERED, MOST_KINDS_AROUND_REMEMBERED,
};

fn numbered(number: usize) -> AsASignatureSeesThem {
    let mut sha256 = [0; 32];
    sha256[24..].copy_from_slice(&number.to_be_bytes());
    AsASignatureSeesThem {
        sha256,
        length: 9,
        kind: ObjectKind::Ole2,
        kinds_around: vec![ObjectKind::Ole2],
        hooks_reached_as: None,
        is_extra_content: false,
    }
}

#[test]
fn only_the_same_bytes_seen_in_the_same_way_are_included() {
    let mut nothing = BytesHoldingNothing::default();
    nothing.remember(numbered(1));

    assert!(nothing.include(&numbered(1)));
    for other in [
        numbered(2),
        AsASignatureSeesThem {
            length: 10,
            ..numbered(1)
        },
        AsASignatureSeesThem {
            kind: ObjectKind::Text,
            ..numbered(1)
        },
        AsASignatureSeesThem {
            kinds_around: vec![ObjectKind::Ole2, ObjectKind::Zip],
            ..numbered(1)
        },
        AsASignatureSeesThem {
            hooks_reached_as: Some(ObjectKind::Ole2),
            ..numbered(1)
        },
        AsASignatureSeesThem {
            is_extra_content: true,
            ..numbered(1)
        },
    ] {
        assert!(!nothing.include(&other), "{other:?}");
    }
}

#[test]
fn no_more_is_remembered_than_the_bounds_allow() {
    let mut nothing = BytesHoldingNothing::default();
    let deep = AsASignatureSeesThem {
        kinds_around: vec![ObjectKind::Zip; MOST_KINDS_AROUND_REMEMBERED + 1],
        ..numbered(0)
    };
    nothing.remember(deep.clone());
    assert!(!nothing.include(&deep));

    for number in 0..=MOST_BYTES_REMEMBERED {
        nothing.remember(numbered(number));
    }
    assert!(nothing.include(&numbered(MOST_BYTES_REMEMBERED - 1)));
    assert!(!nothing.include(&numbered(MOST_BYTES_REMEMBERED)));
}

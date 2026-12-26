use super::DelayedPictures;
use crate::held_bytes::BoundedMemory;

#[test]
fn a_delayed_picture_is_found_in_whatever_order_and_however_often_it_was_noted() {
    let mut delayed = DelayedPictures::none_yet(&BoundedMemory::default());
    assert!(!delayed.one_was_not_followed());
    for at in [9, 3, 7, 3] {
        assert!(delayed.noted(at));
    }
    delayed.put_in_order();
    assert!(delayed.listed_at(4).is_none());
    assert!(delayed.listed_at(u64::MAX).is_none());
    for at in [3, 7, 9] {
        assert!(delayed.one_was_not_followed());
        *delayed.listed_at(at).unwrap() = true;
    }
    assert!(!delayed.one_was_not_followed());
    assert!(delayed.noted(7));
    delayed.put_in_order();
    assert!(!delayed.one_was_not_followed());
}

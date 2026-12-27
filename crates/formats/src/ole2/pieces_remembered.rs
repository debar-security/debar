use std::collections::BTreeMap;
use std::rc::Rc;

pub type Piece = Option<Rc<[u8]>>;

pub struct PiecesRemembered<K> {
    pieces: BTreeMap<K, Piece>,
    at_hand: Option<(K, Piece)>,
}

impl<K: Ord + Copy> PiecesRemembered<K> {
    pub const fn none_yet() -> Self {
        Self {
            pieces: BTreeMap::new(),
            at_hand: None,
        }
    }

    pub fn get(&mut self, of: K) -> Option<Piece> {
        if let Some((last, piece)) = &self.at_hand
            && *last == of
        {
            return Some(piece.clone());
        }
        let piece = self.pieces.get(&of)?.clone();
        self.at_hand = Some((of, piece.clone()));
        Some(piece)
    }

    pub fn holds(&self, of: K) -> bool {
        self.pieces.contains_key(&of)
    }

    pub fn keep_at_hand(&mut self, of: K, piece: Piece) {
        self.at_hand = Some((of, piece));
    }

    pub fn remember(&mut self, of: K, piece: Piece) {
        self.pieces.insert(of, piece);
    }

    pub fn forget_all(&mut self) {
        self.pieces.clear();
        self.at_hand = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_piece_is_given_back_in_any_order_until_all_are_forgotten() {
        let mut remembered = PiecesRemembered::none_yet();
        remembered.remember(1, Some(Rc::from([1])));
        remembered.remember(2, None);

        for _ in 0..2 {
            assert_eq!(remembered.get(1), Some(Some(Rc::from([1]))));
            assert_eq!(remembered.get(1), Some(Some(Rc::from([1]))));
            assert_eq!(remembered.get(2), Some(None));
            assert_eq!(remembered.get(3), None);
        }
        assert!(remembered.holds(2) && !remembered.holds(3));

        remembered.forget_all();

        assert_eq!(remembered.get(2), None);
        assert_eq!(remembered.get(1), None);
    }

    #[test]
    fn a_piece_kept_at_hand_alone_is_given_back_until_another_takes_its_place() {
        let mut remembered = PiecesRemembered::none_yet();

        remembered.keep_at_hand(1, None);
        assert_eq!(remembered.get(1), Some(None));
        assert!(!remembered.holds(1));

        remembered.keep_at_hand(2, None);
        assert_eq!(remembered.get(1), None);
        assert_eq!(remembered.get(2), Some(None));
    }
}

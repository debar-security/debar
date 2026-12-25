use std::cell::Cell;
use std::rc::Rc;

#[derive(Debug, Clone, Default)]
pub struct NotTaken(Rc<Cell<usize>>);

impl NotTaken {
    pub fn is_nothing(&self) -> bool {
        self.0.get() == 0
    }

    pub fn listed<T>(&self, entries: Vec<T>) -> Listed<T> {
        self.0.set(self.0.get().saturating_add(entries.len()));
        Listed {
            entries: entries.into_iter(),
            not_taken: self.clone(),
        }
    }
}

#[derive(Debug)]
#[must_use]
pub struct Listed<T> {
    entries: std::vec::IntoIter<T>,
    not_taken: NotTaken,
}

impl<T> Listed<T> {
    pub fn taken(&mut self) -> Option<T> {
        self.taken_if(|_| true)
    }

    pub fn taken_if(&mut self, belongs: impl FnOnce(&T) -> bool) -> Option<T> {
        if !self.entries.as_slice().first().is_some_and(belongs) {
            return None;
        }
        let left = &self.not_taken.0;
        left.set(left.get().saturating_sub(1));
        self.entries.next()
    }

    pub fn still_listed(&self) -> &[T] {
        self.entries.as_slice()
    }
}

#[cfg(test)]
mod tests {
    use super::NotTaken;

    #[test]
    fn an_entry_nobody_took_stays_owed_though_its_list_was_seen_and_dropped() {
        let not_taken = NotTaken::default();
        let mut sizes = not_taken.listed(vec![5, 6, 7]);
        assert_eq!(sizes.taken(), Some(5));
        assert_eq!(sizes.taken_if(|size| *size == 9), None);
        assert_eq!(sizes.taken_if(|size| *size == 6), Some(6));
        assert_eq!(sizes.still_listed(), [7]);
        drop(sizes);
        assert!(!not_taken.is_nothing());
    }

    #[test]
    fn nothing_is_owed_once_every_entry_of_every_list_is_taken() {
        let not_taken = NotTaken::default();
        assert!(not_taken.is_nothing());
        let mut sizes = not_taken.listed(vec![5]);
        let mut streams = not_taken.listed(vec![(), ()]);
        assert_eq!(sizes.taken(), Some(5));
        assert_eq!(streams.taken(), Some(()));
        assert!(!not_taken.is_nothing());
        assert_eq!(streams.taken(), Some(()));
        assert!(not_taken.is_nothing());
        assert_eq!(streams.taken(), None);
        assert!(not_taken.is_nothing());
    }
}

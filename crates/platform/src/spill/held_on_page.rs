use std::marker::PhantomData;
use std::mem::{align_of, size_of};

use memmap2::MmapMut;
use zeroize::Zeroize;

pub(super) struct HeldOnPage<T> {
    page: Option<MmapMut>,
    held: PhantomData<T>,
}

pub(super) enum NotPlaced<E> {
    DoesNotFit(MmapMut),
    NotMade(MmapMut, E),
}

impl<T> HeldOnPage<T> {
    pub(super) fn place<E>(
        mut page: MmapMut,
        make: impl FnOnce(&mut [u8]) -> Result<T, E>,
    ) -> Result<Self, NotPlaced<E>> {
        let fits = page.len() >= size_of::<T>() && page.as_ptr().align_offset(align_of::<T>()) == 0;
        if !fits {
            return Err(NotPlaced::DoesNotFit(page));
        }
        let (held_area, scratch) = page.split_at_mut(size_of::<T>());
        let outcome = make(scratch);
        scratch.zeroize();
        let value = match outcome {
            Ok(value) => value,
            Err(error) => {
                page.zeroize();
                return Err(NotPlaced::NotMade(page, error));
            }
        };
        // SAFETY: held_area is the first size_of::<T>() bytes of a mapping this
        // function owns exclusively, its start is aligned for T (checked above),
        // and nothing is there to be overwritten without being dropped.
        unsafe { held_area.as_mut_ptr().cast::<T>().write(value) };
        Ok(Self {
            page: Some(page),
            held: PhantomData,
        })
    }

    pub(super) fn get(&self) -> Option<&T> {
        let page = self.page.as_ref()?;
        // SAFETY: while page is Some, its first bytes hold the T written by place,
        // aligned and initialised, and it is dropped only by take_back_the_page,
        // which takes page first; the mapping never moves while self lives, and the
        // returned reference borrows self, so nothing can drop or change it meanwhile.
        Some(unsafe { &*page.as_ptr().cast::<T>() })
    }

    pub(super) fn take_back_the_page(&mut self) -> Option<MmapMut> {
        let mut page = self.page.take()?;
        // SAFETY: page held an initialised T at its start, written by place and
        // dropped nowhere else, since page was Some until the take above; after
        // this the bytes are only zeroed, never read as a T again.
        unsafe { page.as_mut_ptr().cast::<T>().drop_in_place() };
        page.zeroize();
        Some(page)
    }
}

impl<T> Drop for HeldOnPage<T> {
    fn drop(&mut self) {
        drop(self.take_back_the_page());
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::rc::Rc;

    use super::*;

    const PAGE: usize = 4096;

    struct CountsDrops {
        drops: Rc<Cell<u32>>,
        marker: [u8; 16],
    }

    impl Drop for CountsDrops {
        fn drop(&mut self) {
            self.drops.set(self.drops.get().saturating_add(1));
        }
    }

    fn page() -> MmapMut {
        MmapMut::map_anon(PAGE).unwrap()
    }

    #[test]
    fn a_value_made_from_the_scratch_bytes_is_held_on_the_page_and_the_scratch_is_wiped() {
        let drops = Rc::new(Cell::new(0));
        let mut held = HeldOnPage::<CountsDrops>::place(page(), |scratch| {
            scratch[..16].fill(0xAB);
            let mut marker = [0; 16];
            marker.copy_from_slice(&scratch[..16]);
            Ok::<_, ()>(CountsDrops {
                drops: Rc::clone(&drops),
                marker,
            })
        })
        .ok()
        .unwrap();

        assert_eq!(held.get().unwrap().marker, [0xAB; 16]);
        let page = held.take_back_the_page().unwrap();
        assert_eq!(drops.get(), 1);
        assert!(page.iter().all(|byte| *byte == 0));
        assert!(held.get().is_none());
        drop(held);
        assert_eq!(drops.get(), 1, "a value given back is dropped once");
    }

    #[test]
    fn a_value_dropped_with_its_holder_is_dropped_once() {
        let drops = Rc::new(Cell::new(0));
        let held = HeldOnPage::<CountsDrops>::place(page(), |_| {
            Ok::<_, ()>(CountsDrops {
                drops: Rc::clone(&drops),
                marker: [1; 16],
            })
        })
        .ok()
        .unwrap();

        drop(held);
        assert_eq!(drops.get(), 1);
    }

    #[test]
    fn a_value_not_made_leaves_the_page_wiped() {
        let Err(NotPlaced::NotMade(page, "refused")) =
            HeldOnPage::<CountsDrops>::place(page(), |scratch| {
                scratch.fill(7);
                Err("refused")
            })
        else {
            panic!("the value was placed");
        };
        assert!(page.iter().all(|byte| *byte == 0));
    }

    #[test]
    fn a_value_larger_than_the_page_is_not_placed() {
        assert!(matches!(
            HeldOnPage::<[u8; PAGE + 1]>::place(page(), |_| Ok::<_, ()>([0; PAGE + 1])),
            Err(NotPlaced::DoesNotFit(_))
        ));
    }
}

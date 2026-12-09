use std::alloc::{GlobalAlloc, Layout, System};
use std::io;
use std::ops::{Deref, DerefMut};
use std::sync::atomic::{AtomicUsize, Ordering};

use memmap2::MmapMut;

static LIVE_HEAP_BYTES: AtomicUsize = AtomicUsize::new(0);
static LIVE_ANONYMOUS_MAPPING_BYTES: AtomicUsize = AtomicUsize::new(0);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PrivateBytes {
    pub heap: usize,
    pub anonymous_mappings: usize,
}

impl PrivateBytes {
    #[must_use]
    pub fn total(self) -> usize {
        self.heap.saturating_add(self.anonymous_mappings)
    }
}

#[must_use]
pub fn private_bytes_held() -> PrivateBytes {
    PrivateBytes {
        heap: LIVE_HEAP_BYTES.load(Ordering::SeqCst),
        anonymous_mappings: LIVE_ANONYMOUS_MAPPING_BYTES.load(Ordering::SeqCst),
    }
}

pub struct CountingAllocator;

// SAFETY: every call is forwarded unchanged to the system allocator, which upholds
// GlobalAlloc's contract; the counters are only atomics updated beside it, and are
// changed only for an allocation the system allocator made or released.
unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the caller upholds alloc's contract for layout, passed on unchanged.
        let allocated = unsafe { System.alloc(layout) };
        if !allocated.is_null() {
            LIVE_HEAP_BYTES.fetch_add(layout.size(), Ordering::SeqCst);
        }
        allocated
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the caller upholds alloc_zeroed's contract for layout, passed on unchanged.
        let allocated = unsafe { System.alloc_zeroed(layout) };
        if !allocated.is_null() {
            LIVE_HEAP_BYTES.fetch_add(layout.size(), Ordering::SeqCst);
        }
        allocated
    }

    unsafe fn dealloc(&self, allocation: *mut u8, layout: Layout) {
        // SAFETY: the caller upholds dealloc's contract: allocation came from this
        // allocator, which is the system allocator, with this layout.
        unsafe { System.dealloc(allocation, layout) };
        LIVE_HEAP_BYTES.fetch_sub(layout.size(), Ordering::SeqCst);
    }

    unsafe fn realloc(&self, allocation: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        // SAFETY: the caller upholds realloc's contract: allocation came from this
        // allocator, which is the system allocator, with this layout.
        let moved = unsafe { System.realloc(allocation, layout, new_size) };
        if !moved.is_null() {
            LIVE_HEAP_BYTES.fetch_add(new_size, Ordering::SeqCst);
            LIVE_HEAP_BYTES.fetch_sub(layout.size(), Ordering::SeqCst);
        }
        moved
    }
}

pub struct AnonymousMapping {
    mapping: MmapMut,
}

impl AnonymousMapping {
    pub fn of(bytes: usize) -> io::Result<Self> {
        let mapping = MmapMut::map_anon(bytes)?;
        LIVE_ANONYMOUS_MAPPING_BYTES.fetch_add(mapping.len(), Ordering::SeqCst);
        Ok(Self { mapping })
    }
}

impl Deref for AnonymousMapping {
    type Target = MmapMut;

    fn deref(&self) -> &MmapMut {
        &self.mapping
    }
}

impl DerefMut for AnonymousMapping {
    fn deref_mut(&mut self) -> &mut MmapMut {
        &mut self.mapping
    }
}

impl Drop for AnonymousMapping {
    fn drop(&mut self) {
        LIVE_ANONYMOUS_MAPPING_BYTES.fetch_sub(self.mapping.len(), Ordering::SeqCst);
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::alloc::{GlobalAlloc, Layout};

    use super::{AnonymousMapping, CountingAllocator, private_bytes_held};

    #[test]
    fn the_counting_allocator_counts_what_it_holds_and_nothing_it_released() {
        let layout = Layout::from_size_align(4096, 8).unwrap();
        let before = private_bytes_held().heap;
        // SAFETY: layout has a non-zero size.
        let held = unsafe { CountingAllocator.alloc(layout) };
        assert!(!held.is_null());
        let holding = private_bytes_held().heap;
        // SAFETY: held came from CountingAllocator.alloc with this layout, and the
        // new size is non-zero.
        let grown = unsafe { CountingAllocator.realloc(held, layout, 8192) };
        assert!(!grown.is_null());
        let grown_to = private_bytes_held().heap;
        let grown_layout = Layout::from_size_align(8192, 8).unwrap();
        // SAFETY: grown came from CountingAllocator.realloc with this new layout.
        unsafe { CountingAllocator.dealloc(grown, grown_layout) };
        let after = private_bytes_held().heap;

        assert_eq!(holding.wrapping_sub(before), 4096);
        assert_eq!(grown_to.wrapping_sub(before), 8192);
        assert_eq!(after, before);
    }

    #[test]
    #[cfg_attr(miri, ignore = "Miri cannot make an anonymous mapping through memmap2")]
    fn an_anonymous_mapping_is_counted_while_it_is_held() {
        let before = private_bytes_held().anonymous_mappings;
        let mapping = AnonymousMapping::of(3 * 4096).unwrap();
        let holding = private_bytes_held().anonymous_mappings;
        drop(mapping);
        let after = private_bytes_held().anonymous_mappings;

        assert_eq!(holding.wrapping_sub(before), 3 * 4096);
        assert_eq!(after, before);
    }
}

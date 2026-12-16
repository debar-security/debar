use std::cell::Cell;
use std::panic::{self, AssertUnwindSafe};
use std::sync::Once;

pub struct Panicked;

thread_local! {
    static CATCHING: Cell<bool> = const { Cell::new(false) };
}

static QUIET_WHILE_CAUGHT: Once = Once::new();

pub fn caught<T>(decoding: impl FnOnce() -> T) -> Result<T, Panicked> {
    QUIET_WHILE_CAUGHT.call_once(|| {
        let reported_elsewhere = panic::take_hook();
        panic::set_hook(Box::new(move |panicked| {
            if !CATCHING.with(Cell::get) {
                reported_elsewhere(panicked);
            }
        }));
    });
    let catching_around = CATCHING.with(|catching| catching.replace(true));
    let decoded = panic::catch_unwind(AssertUnwindSafe(decoding));
    CATCHING.with(|catching| catching.set(catching_around));
    decoded.map_err(|_| Panicked)
}

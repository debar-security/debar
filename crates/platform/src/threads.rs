use std::fmt;
use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, mpsc};
use std::thread;

const WORKER_STACK_BYTES: usize = 8 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct ThreadCount(NonZeroUsize);

impl ThreadCount {
    pub const ONE: Self = Self(NonZeroUsize::MIN);

    #[must_use]
    pub fn new(count: usize) -> Option<Self> {
        NonZeroUsize::new(count).map(Self)
    }

    #[must_use]
    pub fn get(self) -> usize {
        self.0.get()
    }

    #[must_use]
    pub fn non_zero(self) -> NonZeroUsize {
        self.0
    }
}

impl From<NonZeroUsize> for ThreadCount {
    fn from(count: NonZeroUsize) -> Self {
        Self(count)
    }
}

#[derive(Debug)]
pub enum ThreadsError {
    CannotStart(std::io::Error),
    WorkerPanicked,
}

impl fmt::Display for ThreadsError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CannotStart(error) => write!(formatter, "cannot start a thread: {error}"),
            Self::WorkerPanicked => write!(formatter, "a worker thread panicked"),
        }
    }
}

impl std::error::Error for ThreadsError {}

pub fn each_in_parallel<T, R>(
    items: &[T],
    threads: ThreadCount,
    work: impl Fn(&T) -> R + Sync,
) -> Result<Vec<R>, ThreadsError>
where
    T: Sync,
    R: Send,
{
    let workers = threads.get().min(items.len());
    if workers <= 1 {
        return Ok(items.iter().map(work).collect());
    }
    let next_item = AtomicUsize::new(0);
    let take_items = || {
        let mut done = Vec::new();
        loop {
            let index = next_item.fetch_add(1, Ordering::Relaxed);
            let Some(item) = items.get(index) else {
                return done;
            };
            done.push((index, work(item)));
        }
    };
    let mut indexed = thread::scope(|scope| {
        let mut running = Vec::with_capacity(workers);
        for _ in 0..workers {
            let worker = thread::Builder::new()
                .stack_size(WORKER_STACK_BYTES)
                .spawn_scoped(scope, take_items)
                .map_err(ThreadsError::CannotStart)?;
            running.push(worker);
        }
        let mut indexed = Vec::with_capacity(items.len());
        for worker in running {
            indexed.extend(worker.join().map_err(|_| ThreadsError::WorkerPanicked)?);
        }
        Ok(indexed)
    })?;
    indexed.sort_unstable_by_key(|(index, _)| *index);
    Ok(indexed.into_iter().map(|(_, result)| result).collect())
}

pub fn start_thread<R: Send + 'static>(
    work: impl FnOnce() -> R + Send + 'static,
) -> Result<thread::JoinHandle<R>, ThreadsError> {
    thread::Builder::new()
        .spawn(work)
        .map_err(ThreadsError::CannotStart)
}

pub fn done_on_a_stack_of<R: Send>(
    bytes: usize,
    work: impl FnOnce() -> R + Send,
) -> Result<R, ThreadsError> {
    thread::scope(|scope| {
        thread::Builder::new()
            .stack_size(bytes)
            .spawn_scoped(scope, work)
            .map_err(ThreadsError::CannotStart)?
            .join()
            .map_err(|_| ThreadsError::WorkerPanicked)
    })
}

#[must_use]
pub fn cores_available() -> ThreadCount {
    static COUNTED: OnceLock<ThreadCount> = OnceLock::new();
    *COUNTED.get_or_init(|| thread::available_parallelism().map_or(ThreadCount::ONE, ThreadCount))
}

pub fn each_as_it_finishes<T, R>(
    mut items: impl Iterator<Item = T> + Send,
    threads: ThreadCount,
    work: impl Fn(T) -> R + Sync,
    mut finished: impl FnMut(R) -> Continue,
    mut finished_after_the_stop: impl FnMut(R),
) -> Result<(), ThreadsError>
where
    T: Send,
    R: Send,
{
    if threads.get() <= 1 {
        for item in items {
            if finished(work(item)) == Continue::Stop {
                break;
            }
        }
        return Ok(());
    }
    let (item_sender, item_receiver) = mpsc::sync_channel::<T>(threads.get());
    let item_receiver = Arc::new(Mutex::new(item_receiver));
    let (result_sender, result_receiver) = mpsc::sync_channel::<R>(threads.get());
    let stopped = AtomicBool::new(false);
    let work = &work;
    let stopped_ref = &stopped;
    thread::scope(|scope| {
        let mut running = Vec::with_capacity(threads.get().saturating_add(1));
        for _ in 0..threads.get() {
            let result_sender = result_sender.clone();
            let item_receiver = Arc::clone(&item_receiver);
            let worker = thread::Builder::new()
                .stack_size(WORKER_STACK_BYTES)
                .spawn_scoped(scope, move || {
                    while let Some(item) = next_item(&item_receiver) {
                        if result_sender.send(work(item)).is_err() {
                            return;
                        }
                    }
                });
            match worker {
                Ok(worker) => running.push(worker),
                Err(error) => {
                    drop(item_sender);
                    return Err(ThreadsError::CannotStart(error));
                }
            }
        }
        drop(item_receiver);
        drop(result_sender);
        let feeder = thread::Builder::new()
            .stack_size(WORKER_STACK_BYTES)
            .spawn_scoped(scope, move || {
                while !stopped_ref.load(Ordering::Acquire) {
                    let Some(item) = items.next() else {
                        return;
                    };
                    if item_sender.send(item).is_err() {
                        return;
                    }
                }
            })
            .map_err(ThreadsError::CannotStart)?;
        running.push(feeder);
        let mut results = result_receiver.iter();
        for result in results.by_ref() {
            if finished(result) == Continue::Stop {
                stopped.store(true, Ordering::Release);
                break;
            }
        }
        results.for_each(&mut finished_after_the_stop);
        let mut panicked = false;
        for running in running {
            panicked |= running.join().is_err();
        }
        if panicked {
            Err(ThreadsError::WorkerPanicked)
        } else {
            Ok(())
        }
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Continue {
    Next,
    Stop,
}

fn next_item<T>(items: &Mutex<mpsc::Receiver<T>>) -> Option<T> {
    items.lock().ok()?.recv().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_item_finishes_once_at_any_thread_count() {
        for threads in [1, 2, 7] {
            let mut finished = Vec::new();
            each_as_it_finishes(
                0..100_u32,
                ThreadCount::new(threads).unwrap(),
                |item| item.saturating_mul(2),
                |result| {
                    finished.push(result);
                    Continue::Next
                },
                |_| {},
            )
            .unwrap();
            finished.sort_unstable();
            assert_eq!(finished, (0..100).map(|item| item * 2).collect::<Vec<_>>());
        }
    }

    #[test]
    fn with_one_thread_items_finish_in_their_order() {
        let mut finished = Vec::new();
        each_as_it_finishes(
            0..10_u32,
            ThreadCount::ONE,
            |item| item,
            |result| {
                finished.push(result);
                Continue::Next
            },
            |_| {},
        )
        .unwrap();
        assert_eq!(finished, (0..10).collect::<Vec<_>>());
    }

    #[test]
    fn once_stopped_no_further_item_is_taken_and_every_result_already_due_comes_after_the_stop() {
        for threads in [1, 4] {
            let taken = AtomicUsize::new(0);
            let mut delivered = 0_usize;
            let mut after_the_stop = 0_usize;
            let items = (0..1_000_u32).inspect(|_| {
                taken.fetch_add(1, Ordering::Relaxed);
            });
            each_as_it_finishes(
                items,
                ThreadCount::new(threads).unwrap(),
                |item| item,
                |_| {
                    delivered += 1;
                    Continue::Stop
                },
                |_| after_the_stop += 1,
            )
            .unwrap();
            let taken = taken.load(Ordering::Relaxed);
            assert_eq!(delivered, 1);
            assert_eq!(delivered + after_the_stop, taken, "{threads}");
            assert!(taken <= 2 + 3 * threads, "{threads}");
        }
    }
}

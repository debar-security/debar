use std::io;

#[cfg(target_os = "linux")]
use hardware_counter::HardwareCounter;

#[cfg(not(target_os = "macos"))]
const NANOSECONDS_IN_A_SECOND: u64 = 1_000_000_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkCountedIn {
    Instructions,
    ProcessorNanoseconds,
}

#[derive(Debug)]
pub struct ProcessorWork {
    source: Source,
}

#[derive(Debug)]
enum Source {
    #[cfg(target_os = "linux")]
    HardwareCounter(HardwareCounter),
    #[cfg(target_os = "macos")]
    InstructionsOfThisProcess,
    #[cfg(not(target_os = "macos"))]
    ProcessorTimeOfThisProcess,
}

impl ProcessorWork {
    #[must_use]
    pub fn most_exact_here() -> Self {
        #[cfg(target_os = "linux")]
        if let Some(counter) = HardwareCounter::that_counts() {
            return Self {
                source: Source::HardwareCounter(counter),
            };
        }
        #[cfg(target_os = "macos")]
        return Self {
            source: Source::InstructionsOfThisProcess,
        };
        #[cfg(not(target_os = "macos"))]
        Self {
            source: Source::ProcessorTimeOfThisProcess,
        }
    }

    #[must_use]
    pub const fn counted_in(&self) -> WorkCountedIn {
        match self.source {
            #[cfg(target_os = "linux")]
            Source::HardwareCounter(_) => WorkCountedIn::Instructions,
            #[cfg(target_os = "macos")]
            Source::InstructionsOfThisProcess => WorkCountedIn::Instructions,
            #[cfg(not(target_os = "macos"))]
            Source::ProcessorTimeOfThisProcess => WorkCountedIn::ProcessorNanoseconds,
        }
    }

    pub fn so_far(&mut self) -> io::Result<u64> {
        match &mut self.source {
            #[cfg(target_os = "linux")]
            Source::HardwareCounter(counter) => counter.instructions(),
            #[cfg(target_os = "macos")]
            Source::InstructionsOfThisProcess => instructions_of_this_process(),
            #[cfg(not(target_os = "macos"))]
            Source::ProcessorTimeOfThisProcess => processor_time_of_this_process(),
        }
    }
}

#[cfg(not(target_os = "macos"))]
fn processor_time_of_this_process() -> io::Result<u64> {
    let mut time = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `time` is a timespec this function owns, and clock_gettime only writes one there.
    let read = unsafe { libc::clock_gettime(libc::CLOCK_PROCESS_CPUTIME_ID, &raw mut time) };
    if read != 0 {
        return Err(io::Error::last_os_error());
    }
    let seconds = u64::try_from(time.tv_sec).map_err(io::Error::other)?;
    let nanoseconds = u64::try_from(time.tv_nsec).map_err(io::Error::other)?;
    Ok(seconds
        .saturating_mul(NANOSECONDS_IN_A_SECOND)
        .saturating_add(nanoseconds))
}

#[cfg(target_os = "macos")]
fn instructions_of_this_process() -> io::Result<u64> {
    let process = i32::try_from(std::process::id()).map_err(io::Error::other)?;
    let mut usage = std::mem::MaybeUninit::<libc::rusage_info_v4>::zeroed();
    // SAFETY: `usage` has the size and alignment of the rusage_info_v4 the RUSAGE_INFO_V4
    // flavour makes proc_pid_rusage write, and nothing else holds it.
    let read =
        unsafe { libc::proc_pid_rusage(process, libc::RUSAGE_INFO_V4, usage.as_mut_ptr().cast()) };
    if read != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: rusage_info_v4 holds only integers, so the zeroed bytes were already a valid one,
    // and the call above filled it.
    Ok(unsafe { usage.assume_init() }.ri_instructions)
}

#[cfg(target_os = "linux")]
mod hardware_counter {
    use std::fs::File;
    use std::io::{self, Read as _};
    use std::os::fd::FromRawFd as _;

    const DESCRIPTION_BYTES: u64 = 64;
    const HARDWARE_EVENT: u64 = 0;
    const INSTRUCTIONS_RETIRED: u64 = 1;
    const LEAVE_OUT_THE_KERNEL: u64 = 1 << 5;
    const LEAVE_OUT_THE_HYPERVISOR: u64 = 1 << 6;
    const THIS_PROCESS: libc::pid_t = 0;
    const ON_ANY_PROCESSOR: libc::c_int = -1;
    const IN_NO_GROUP: libc::c_int = -1;
    const CLOSED_IN_CHILD_PROCESSES: libc::c_ulong = 1 << 3;
    const WORK_TO_SEE_IT_COUNT: u64 = 1_000;

    #[derive(Debug)]
    pub(super) struct HardwareCounter {
        event: File,
    }

    impl HardwareCounter {
        pub(super) fn that_counts() -> Option<Self> {
            let mut counter = Self::open().ok()?;
            let before = counter.instructions().ok()?;
            std::hint::black_box((0..WORK_TO_SEE_IT_COUNT).fold(0, |sum: u64, next| {
                std::hint::black_box(sum.wrapping_add(next))
            }));
            let after = counter.instructions().ok()?;
            (after.saturating_sub(before) >= WORK_TO_SEE_IT_COUNT).then_some(counter)
        }

        fn open() -> io::Result<Self> {
            let description: [u64; 8] = [
                HARDWARE_EVENT | (DESCRIPTION_BYTES << 32),
                INSTRUCTIONS_RETIRED,
                0,
                0,
                0,
                LEAVE_OUT_THE_KERNEL | LEAVE_OUT_THE_HYPERVISOR,
                0,
                0,
            ];
            // SAFETY: the kernel reads the 64 bytes the description declares as its own size,
            // which is the whole array, alive across the call, and writes nothing.
            let opened = unsafe {
                libc::syscall(
                    libc::SYS_perf_event_open,
                    description.as_ptr(),
                    THIS_PROCESS,
                    ON_ANY_PROCESSOR,
                    IN_NO_GROUP,
                    CLOSED_IN_CHILD_PROCESSES,
                )
            };
            let descriptor = i32::try_from(opened).map_err(io::Error::other)?;
            if descriptor < 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: the call above opened this descriptor just now, so nothing else owns it.
            let event = unsafe { File::from_raw_fd(descriptor) };
            Ok(Self { event })
        }

        pub(super) fn instructions(&mut self) -> io::Result<u64> {
            let mut count = [0; size_of::<u64>()];
            self.event.read_exact(&mut count)?;
            Ok(u64::from_ne_bytes(count))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::ProcessorWork;

    fn work_of(additions: u64) -> u64 {
        let mut work = ProcessorWork::most_exact_here();
        let before = work.so_far().unwrap();
        std::hint::black_box((0..additions).fold(0, |sum: u64, next| {
            std::hint::black_box(sum.wrapping_add(next))
        }));
        work.so_far().unwrap().saturating_sub(before)
    }

    #[test]
    fn a_hundred_times_the_work_counts_as_far_more() {
        assert!(work_of(10_000_000) > work_of(100_000).saturating_mul(10));
    }
}

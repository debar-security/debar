use std::fmt;
use std::io;

const MOST_BYTES_PER_DRAW: usize = 256;

#[derive(Debug)]
pub struct RandomnessUnavailable {
    pub reason: io::Error,
}

impl fmt::Display for RandomnessUnavailable {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "the operating system gave no random bytes: {}",
            self.reason
        )
    }
}

impl std::error::Error for RandomnessUnavailable {}

pub fn fill_with_random_bytes(destination: &mut [u8]) -> Result<(), RandomnessUnavailable> {
    for draw in destination.chunks_mut(MOST_BYTES_PER_DRAW) {
        EntropyDraw::fill(draw)?;
    }
    Ok(())
}

struct EntropyDraw;

impl EntropyDraw {
    fn fill(draw: &mut [u8]) -> Result<(), RandomnessUnavailable> {
        // SAFETY: draw is a live, writable slice of draw.len() bytes, which chunks_mut
        // keeps at most 256, the most getentropy accepts; getentropy writes only within it.
        let outcome = unsafe { libc::getentropy(draw.as_mut_ptr().cast(), draw.len()) };
        if outcome == 0 {
            Ok(())
        } else {
            Err(RandomnessUnavailable {
                reason: io::Error::last_os_error(),
            })
        }
    }
}

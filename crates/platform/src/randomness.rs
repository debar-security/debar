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

pub(crate) fn random_name(
    random_bytes: usize,
    prefix: &str,
) -> Result<String, RandomnessUnavailable> {
    let mut drawn = vec![0; random_bytes];
    fill_with_random_bytes(&mut drawn)?;
    let mut name = String::from(prefix);
    for byte in drawn {
        name.extend(char::from_digit(u32::from(byte >> 4), 16));
        name.extend(char::from_digit(u32::from(byte & 0xf), 16));
    }
    Ok(name)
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

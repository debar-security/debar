use debar_matching::{DigestNeed, DigestsInProgress, ObjectDigests, WorkMeter};
use debar_platform::input::InputError;
pub use debar_platform::input::ObjectBytes;

pub(crate) const CHUNK_LENGTH: usize = 128 * 1024;

pub(crate) enum ChunkUse {
    Continue,
    Stop,
}

#[derive(Clone, Copy)]
pub(crate) enum Reading {
    Counted,
    Again,
}

#[derive(Clone, Copy)]
pub(crate) enum ReadThrough {
    ToTheEnd,
    StoppedAt(u64),
}

pub(crate) fn read_in_chunks(
    bytes: &dyn ObjectBytes,
    reading: Reading,
    use_chunk: impl FnMut(&[u8]) -> ChunkUse,
) -> Result<ReadThrough, InputError> {
    read_in_chunks_from(bytes, 0, reading, use_chunk)
}

pub(crate) fn read_in_chunks_from(
    bytes: &dyn ObjectBytes,
    from: u64,
    reading: Reading,
    mut use_chunk: impl FnMut(&[u8]) -> ChunkUse,
) -> Result<ReadThrough, InputError> {
    let length = bytes.length();
    let mut chunk = vec![
        0u8;
        usize::try_from(length)
            .unwrap_or(CHUNK_LENGTH)
            .min(CHUNK_LENGTH)
    ];
    let mut offset = from;
    while offset < length {
        let wanted = length
            .saturating_sub(offset)
            .min(u64::try_from(CHUNK_LENGTH).unwrap_or(u64::MAX));
        let filled = chunk
            .get_mut(..usize::try_from(wanted).unwrap_or(CHUNK_LENGTH))
            .unwrap_or_default();
        match reading {
            Reading::Counted => bytes.read_at(offset, filled)?,
            Reading::Again => bytes.read_again_at(offset, filled)?,
        }
        offset = offset.saturating_add(wanted);
        if let ChunkUse::Stop = use_chunk(filled) {
            return Ok(ReadThrough::StoppedAt(offset));
        }
    }
    Ok(ReadThrough::ToTheEnd)
}

pub(crate) fn digests_of(
    bytes: &dyn ObjectBytes,
    need: DigestNeed,
    work: WorkMeter,
) -> Result<ObjectDigests, InputError> {
    let mut digesting = DigestsInProgress::new(need, work);
    let mut spent = None;
    read_in_chunks(bytes, Reading::Counted, |chunk| {
        match digesting.update(chunk) {
            Ok(()) => ChunkUse::Continue,
            Err(error) => {
                spent = Some(error);
                ChunkUse::Stop
            }
        }
    })?;
    match spent {
        Some(error) => Err(error),
        None => Ok(digesting.finish()),
    }
}

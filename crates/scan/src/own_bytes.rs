use debar_formats::executable_layout;
use debar_image::Image;
use debar_matching::{
    ByteWork, DigestNeed, DigestsInProgress, MatchedGroups, ObjectDigests, ObjectSource,
    PatternOutcomes, PatternRequest, PatternScan, PatternScanError, ScanEnd, ScanProgress,
    WholeObjectEnd, WorkMeter,
};

use debar_platform::input::InputError;

use crate::object_bytes::{ChunkUse, ObjectBytes, ReadThrough, Reading, read_in_chunks};
use crate::report::ScanFailure;
use crate::sightings::ReadsWatched;

pub(crate) struct OwnBytesMatched {
    pub(crate) outcomes: PatternOutcomes,
    pub(crate) digests_while_read: Option<ObjectDigests>,
}

pub(crate) fn match_own_bytes(
    image: &Image<'_>,
    bytes: &ReadsWatched<'_>,
    request: PatternRequest<'_>,
    digest_need: DigestNeed,
    matched_before: &MatchedGroups,
    work: &mut WorkMeter,
) -> Result<OwnBytesMatched, ScanFailure> {
    let kind = request.selection.kind();
    let layout_work = work.clone();
    let mut scan = PatternScan::reusing_with_layout_for(
        image,
        request,
        ObjectSource::Read(bytes),
        |version_information| executable_layout(kind, bytes, &layout_work, version_information),
        matched_before,
        work,
    )?;
    let mut digesting =
        (!digest_need.is_empty()).then(|| DigestsInProgress::new(digest_need, work.clone()));
    let mut digests_while_read = None;
    loop {
        if scan.needs_the_bytes() || digesting.is_some() {
            let fed = feed_the_object(&mut scan, bytes, digesting.as_mut(), work)?;
            let read_through = match fed {
                Fed::ReadThrough(read_through) if !work.ran_out() => read_through,
                Fed::ReadThrough(_) | Fed::OutOfWork => {
                    return Ok(OwnBytesMatched {
                        outcomes: scan.cut_short()?,
                        digests_while_read: None,
                    });
                }
            };
            if let (Some(digesting), ReadThrough::ToTheEnd) = (digesting.take(), read_through) {
                digests_while_read = Some(digesting.finish());
            }
        } else {
            scan.skip(usize::try_from(bytes.length()).unwrap_or(usize::MAX))?;
        }
        match scan.finish()? {
            ScanEnd::Complete(outcomes) => {
                return Ok(OwnBytesMatched {
                    outcomes,
                    digests_while_read,
                });
            }
            ScanEnd::SecondPassNeeded(second) => scan = *second,
            ScanEnd::WholeObjectNeeded(waiting) => {
                let matched = match bytes.whole_in_memory()? {
                    Some(in_memory) => waiting.match_bytes_in_memory_within(in_memory, work)?,
                    None => waiting.match_whole_object_within(bytes, work)?,
                };
                let outcomes = match matched {
                    WholeObjectEnd::Complete(outcomes) | WholeObjectEnd::OutOfWork(outcomes) => {
                        outcomes
                    }
                };
                return Ok(OwnBytesMatched {
                    outcomes,
                    digests_while_read,
                });
            }
        }
    }
}

enum Fed {
    ReadThrough(ReadThrough),
    OutOfWork,
}

fn feed_the_object(
    scan: &mut PatternScan<'_, '_, '_>,
    bytes: &dyn ObjectBytes,
    mut digesting: Option<&mut DigestsInProgress>,
    work: &mut WorkMeter,
) -> Result<Fed, ScanFailure> {
    let mut refused: Option<PatternScanError> = None;
    let mut digest_stopped: Option<InputError> = None;
    let matching = scan.needs_the_bytes();
    let read_through = read_in_chunks(bytes, Reading::Counted, |chunk| {
        if matching {
            work.charge_bytes(
                ByteWork::MatchedBeyondItsRead,
                u64::try_from(chunk.len()).unwrap_or(u64::MAX),
            );
        }
        if work.ran_out() {
            return ChunkUse::Stop;
        }
        if let Some(digesting) = digesting.as_deref_mut()
            && let Err(error) = digesting.update(chunk)
        {
            digest_stopped = Some(error);
            return ChunkUse::Stop;
        }
        match scan.feed(chunk) {
            Ok(ScanProgress::Continue) => ChunkUse::Continue,
            Ok(ScanProgress::Stopped) | Err(PatternScanError::Input(InputError::WorkSpent)) => {
                ChunkUse::Stop
            }
            Err(error) => {
                refused = Some(error);
                ChunkUse::Stop
            }
        }
    });
    let read_through = match digest_stopped {
        Some(error) => Err(error),
        None => read_through,
    };
    let read_through = match read_through {
        Ok(read_through) => read_through,
        Err(InputError::WorkSpent) => return Ok(Fed::OutOfWork),
        Err(error) => return Err(error.into()),
    };
    if let Some(error) = refused {
        return Err(error.into());
    }
    if let ReadThrough::StoppedAt(offset) = read_through
        && !work.ran_out()
    {
        let rest = bytes.length().saturating_sub(offset);
        scan.skip(usize::try_from(rest).unwrap_or(usize::MAX))?;
    }
    Ok(Fed::ReadThrough(read_through))
}

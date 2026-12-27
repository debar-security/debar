use debar_formats::{RoomForVersionInformation, executable_layout};
use debar_image::Image;
use debar_matching::{
    AdmitsBeyondTheReference, ByteWork, DigestNeed, DigestsInProgress, MatchedGroups,
    ObjectDigests, ObjectSource, PatternOutcomes, PatternRequest, PatternScan, PatternScanError,
    ScanEnd, ScanProgress, WholeObjectEnd, WorkMeter,
};

use debar_platform::input::InputError;

use crate::object_bytes::{
    ChunkUse, ObjectBytes, ReadThrough, Reading, read_in_chunks, read_in_chunks_from,
};
use crate::report::ScanFailure;
use crate::sightings::ReadsWatched;

#[derive(Debug, Clone, Copy)]
pub(crate) struct DigestsWhileRead {
    pub(crate) needed: DigestNeed,
    pub(crate) past_the_patterns: DigestNeed,
}

pub(crate) enum OwnBytesEnd {
    Matched(OwnBytesMatched),
    ScannedFileUnconfirmed {
        found_before: PatternOutcomes,
        failure: ScanFailure,
    },
}

pub(crate) struct OwnBytesMatched {
    pub(crate) outcomes: PatternOutcomes,
    pub(crate) digests_while_read: Option<ObjectDigests>,
}

pub(crate) struct MatchingAllowance<'a> {
    pub(crate) work: &'a mut WorkMeter,
    pub(crate) version_information: &'a mut RoomForVersionInformation,
}

pub(crate) fn match_own_bytes(
    image: &Image<'_>,
    bytes: &ReadsWatched<'_>,
    request: PatternRequest<'_>,
    digests: DigestsWhileRead,
    matched_before: &MatchedGroups,
    admits_beyond_the_reference: Option<Box<AdmitsBeyondTheReference<'_>>>,
    allowance: MatchingAllowance<'_>,
) -> Result<OwnBytesEnd, ScanFailure> {
    let MatchingAllowance {
        work,
        version_information: room_for_version_information,
    } = allowance;
    let kind = request.selection.kind();
    let layout_work = work.clone();
    let mut scan = PatternScan::reusing_with_layout_for(
        image,
        request,
        ObjectSource::Read(bytes),
        |version_information| {
            executable_layout(
                kind,
                bytes,
                &layout_work,
                version_information,
                room_for_version_information,
            )
        },
        matched_before,
        work,
    )?;
    if let Some(admits) = admits_beyond_the_reference {
        scan = scan.holding_finds_beyond_the_reference_only_where(admits);
    }
    let mut digesting =
        (!digests.needed.is_empty()).then(|| DigestsInProgress::new(digests.needed, work.clone()));
    let mut digests_while_read = None;
    loop {
        if scan.needs_the_bytes() || digesting.is_some() {
            let fed = feed_the_object(
                &mut scan,
                bytes,
                digesting.as_mut(),
                digests.past_the_patterns,
                work,
            )?;
            let read_through = match fed {
                Fed::ReadThrough(read_through) if !work.ran_out() => read_through,
                Fed::ReadThrough(_) | Fed::OutOfWork => {
                    return Ok(OwnBytesEnd::Matched(OwnBytesMatched {
                        outcomes: scan.cut_short()?,
                        digests_while_read,
                    }));
                }
                Fed::ScannedFileUnconfirmed(failure) => {
                    return Ok(OwnBytesEnd::ScannedFileUnconfirmed {
                        found_before: scan.cut_short()?,
                        failure,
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
            ScanEnd::Complete(outcomes) | ScanEnd::OutOfWork(outcomes) => {
                return Ok(OwnBytesEnd::Matched(OwnBytesMatched {
                    outcomes,
                    digests_while_read,
                }));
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
                return Ok(OwnBytesEnd::Matched(OwnBytesMatched {
                    outcomes,
                    digests_while_read,
                }));
            }
        }
    }
}

enum Fed {
    ReadThrough(ReadThrough),
    OutOfWork,
    ScannedFileUnconfirmed(ScanFailure),
}

fn fed_until_the_read_failed(error: InputError) -> Result<Fed, ScanFailure> {
    let failure = ScanFailure::from(error);
    if failure.leaves_the_scanned_file_unconfirmed() {
        Ok(Fed::ScannedFileUnconfirmed(failure))
    } else {
        Err(failure)
    }
}

fn feed_the_object(
    scan: &mut PatternScan<'_, '_, '_>,
    bytes: &dyn ObjectBytes,
    mut digesting: Option<&mut DigestsInProgress>,
    digested_past_the_patterns: DigestNeed,
    work: &mut WorkMeter,
) -> Result<Fed, ScanFailure> {
    let mut refused: Option<PatternScanError> = None;
    let mut digest_stopped: Option<InputError> = None;
    let mut patterns_stopped = false;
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
            Ok(ScanProgress::Stopped) => {
                patterns_stopped = true;
                ChunkUse::Stop
            }
            Err(PatternScanError::Input(InputError::WorkSpent)) => ChunkUse::Stop,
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
        Err(error) => return fed_until_the_read_failed(error),
    };
    if let Some(error) = refused {
        return Err(error.into());
    }
    if let ReadThrough::StoppedAt(offset) = read_through
        && !work.ran_out()
    {
        let rest = bytes.length().saturating_sub(offset);
        scan.skip(usize::try_from(rest).unwrap_or(usize::MAX))?;
        if let Some(digesting) = digesting
            && patterns_stopped
            && !digested_past_the_patterns.is_empty()
        {
            digesting.keep_only(digested_past_the_patterns);
            match digested_to_the_end(bytes, offset, digesting, work) {
                Ok(true) => return Ok(Fed::ReadThrough(ReadThrough::ToTheEnd)),
                Ok(false) => {}
                Err(error) => return fed_until_the_read_failed(error),
            }
        }
    }
    Ok(Fed::ReadThrough(read_through))
}

fn digested_to_the_end(
    bytes: &dyn ObjectBytes,
    from: u64,
    digesting: &mut DigestsInProgress,
    work: &WorkMeter,
) -> Result<bool, InputError> {
    work.unstopped_while(|| {
        let mut digest_stopped = None;
        let read = read_in_chunks_from(bytes, from, Reading::Counted, |chunk| {
            match digesting.update(chunk) {
                Ok(()) => ChunkUse::Continue,
                Err(error) => {
                    digest_stopped = Some(error);
                    ChunkUse::Stop
                }
            }
        });
        match (read, digest_stopped) {
            (Ok(ReadThrough::ToTheEnd), None) => Ok(true),
            (Err(InputError::WorkSpent), _)
            | (_, Some(InputError::WorkSpent))
            | (Ok(ReadThrough::StoppedAt(_)), None) => Ok(false),
            (Err(error), _) | (_, Some(error)) => Err(error),
        }
    })
}

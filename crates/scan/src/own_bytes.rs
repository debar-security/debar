use debar_formats::executable_layout;
use debar_image::{Image, ObjectKind};
use debar_matching::{
    DigestNeed, DigestsInProgress, GroupSelection, MatchedGroups, ObjectDigests, PatternOutcomes,
    PatternRequest, PatternScan, PatternScanError, ScanEnd, ScanProgress, WholeObjectEnd,
    WorkMeter,
};
use debar_platform::input::InputError;

use crate::object_bytes::{ChunkUse, ObjectBytes, ReadThrough, read_in_chunks};
use crate::report::ScanFailure;

pub(crate) struct OwnBytesMatched {
    pub(crate) outcomes: PatternOutcomes,
    pub(crate) digests_while_read: Option<ObjectDigests>,
}

pub(crate) fn match_own_bytes(
    image: &Image<'_>,
    bytes: &dyn ObjectBytes,
    request: PatternRequest<'_>,
    digest_need: DigestNeed,
    matched_before: &MatchedGroups,
    work: &mut WorkMeter,
) -> Result<OwnBytesMatched, ScanFailure> {
    let kind = selected_kind(request.selection);
    let mut layout_unread: Option<InputError> = None;
    let mut scan = PatternScan::reusing(
        image,
        request,
        || {
            executable_layout(kind, bytes).unwrap_or_else(|error| {
                layout_unread = Some(error);
                None
            })
        },
        matched_before,
    )?;
    if let Some(error) = layout_unread {
        return Err(error.into());
    }
    let mut digesting = (!digest_need.is_empty()).then(|| DigestsInProgress::new(digest_need));
    let mut digests_while_read = None;
    loop {
        if scan.needs_the_bytes() || digesting.is_some() {
            let read_through = feed_the_object(&mut scan, bytes, digesting.as_mut(), work)?;
            if work.ran_out() {
                return Ok(OwnBytesMatched {
                    outcomes: scan.cut_short()?,
                    digests_while_read: None,
                });
            }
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
                let outcomes = match waiting.match_whole_object_within(bytes, work)? {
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

const fn selected_kind(selection: GroupSelection) -> ObjectKind {
    match selection {
        GroupSelection::ForKind(kind)
        | GroupSelection::ForKindRecognisingTypes(kind)
        | GroupSelection::TypeRecognitionOnly(kind)
        | GroupSelection::TypeRecognitionAtEveryOffset(kind) => kind,
    }
}

fn feed_the_object(
    scan: &mut PatternScan<'_, '_, '_>,
    bytes: &dyn ObjectBytes,
    mut digesting: Option<&mut DigestsInProgress>,
    work: &mut WorkMeter,
) -> Result<ReadThrough, ScanFailure> {
    let mut refused: Option<PatternScanError> = None;
    let read_through = read_in_chunks(bytes, |chunk| {
        work.charge(u64::try_from(chunk.len()).unwrap_or(u64::MAX));
        if work.ran_out() {
            return ChunkUse::Stop;
        }
        if let Some(digesting) = digesting.as_deref_mut() {
            digesting.update(chunk);
        }
        match scan.feed(chunk) {
            Ok(ScanProgress::Continue) => ChunkUse::Continue,
            Ok(ScanProgress::Stopped) => ChunkUse::Stop,
            Err(error) => {
                refused = Some(error);
                ChunkUse::Stop
            }
        }
    })?;
    if let Some(error) = refused {
        return Err(error.into());
    }
    if let ReadThrough::StoppedAt(offset) = read_through
        && !work.ran_out()
    {
        let rest = bytes.length().saturating_sub(offset);
        scan.skip(usize::try_from(rest).unwrap_or(usize::MAX))?;
    }
    Ok(read_through)
}

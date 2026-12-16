use std::rc::Rc;

use debar_platform::input::InputError;

use crate::held_bytes::Pieces;
use crate::object::Object;
use crate::pdf::filters::{
    Decoded, HeldRoom, Resume, SourceFactory, StageOutcome, StageReport, pipeline,
};
use crate::pdf::object_streams::Decoding;
use crate::pdf::objects::Filter;
use crate::pulled::{Reading, SourceHolds, WindowSource};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Content {
    Raw,
    Nothing,
    Decoded { through: usize, length: u64 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChainVerdict {
    pub scanned: Content,
    pub object_stream: Option<Content>,
    pub needed_beyond_the_limit: Option<u64>,
}

pub fn verdict(reports: &[StageReport]) -> ChainVerdict {
    let mut decoded = 0usize;
    let mut emptied = false;
    let mut failed = false;
    let mut needed_beyond_the_limit = None;
    for report in reports {
        match report.outcome {
            StageOutcome::Decoded if report.produced == 0 => {
                emptied = true;
                break;
            }
            StageOutcome::Decoded => decoded = decoded.saturating_add(1),
            StageOutcome::Untouched => break,
            StageOutcome::Failed => {
                failed = true;
                needed_beyond_the_limit = report.needed_beyond_the_limit;
                break;
            }
        }
    }
    let scanned = match decoded.checked_sub(1).and_then(|last| reports.get(last)) {
        None => Content::Raw,
        Some(_) if emptied => Content::Nothing,
        Some(last) => Content::Decoded {
            through: decoded,
            length: last.produced,
        },
    };
    let object_stream = if failed {
        None
    } else if emptied {
        Some(Content::Nothing)
    } else {
        Some(scanned)
    };
    ChainVerdict {
        scanned,
        object_stream,
        needed_beyond_the_limit,
    }
}

#[derive(Clone)]
pub struct StreamWindow<'o> {
    pub document: Object<'o>,
    pub offset: u64,
    pub length: u64,
    pub retry_points: Rc<[Option<u64>]>,
    pub decoding_holds: SourceHolds,
}

impl<'o> StreamWindow<'o> {
    pub fn new(document: Object<'o>, offset: u64, length: u64) -> Self {
        Self {
            document,
            offset,
            length,
            retry_points: Rc::from([]),
            decoding_holds: SourceHolds::OF_A_WINDOW_SOURCE,
        }
    }

    fn source(&self) -> SourceFactory<'o> {
        let window = self.clone();
        Rc::new(move |reading| {
            Box::new(WindowSource::new(
                window.document.clone(),
                window.offset,
                window.length,
                reading,
            ))
        })
    }

    pub fn decoding(&self, filters: &[Filter], reading: Reading) -> Box<dyn Decoded + 'o> {
        pipeline(
            self.source(),
            filters,
            None,
            reading,
            &self.document.work(),
            Resume {
                retry_points: &self.retry_points,
                room: None,
            },
        )
        .output
    }

    pub fn resuming_at(self, retry_points: Vec<Option<u64>>, decoding_holds: SourceHolds) -> Self {
        Self {
            retry_points: retry_points.into(),
            decoding_holds,
            ..self
        }
    }

    pub fn decoded_again(&self, filters: &[Filter]) -> Decoding<'o> {
        let window = self.clone();
        let filters = filters.to_vec();
        let source = SourceHolds {
            state: self.decoding_holds.state,
            pulled_at_once: self.decoding_holds.state,
        }
        .at_most(self.decoding_holds)
        .at_most(SourceHolds::OF_A_WINDOW_SOURCE);
        Decoding::new(
            Rc::new(move || window.decoding(&filters, Reading::Again)),
            source,
        )
    }
}

pub struct Measured {
    pub verdict: ChainVerdict,
    pub held: Option<Pieces>,
    pub retry_points: Vec<Option<u64>>,
    pub decoding_holds: SourceHolds,
}

pub fn measure(
    stream: &StreamWindow<'_>,
    filters: &[Filter],
    limit: Option<u64>,
    most_held: u64,
) -> Result<Measured, InputError> {
    if filters.is_empty() {
        return Ok(Measured {
            verdict: verdict(&[]),
            held: None,
            retry_points: Vec::new(),
            decoding_holds: SourceHolds::OF_A_WINDOW_SOURCE,
        });
    }
    let room = HeldRoom::within(most_held);
    let mut decoding = pipeline(
        stream.source(),
        filters,
        limit,
        Reading::First,
        &stream.document.work(),
        Resume {
            retry_points: &stream.retry_points,
            room: Some(Rc::clone(&room)),
        },
    );
    let (whole, decoding_holds) = pulled_within(decoding.output.as_mut(), &room)?;
    let reports: Vec<StageReport> = decoding.reports.iter().map(|report| report.get()).collect();
    let verdict = verdict(&reports);
    let held = match (whole, verdict.scanned) {
        (Some(bytes), Content::Decoded { through, .. }) if through == filters.len() => Some(bytes),
        _ => None,
    };
    Ok(Measured {
        verdict,
        held,
        retry_points: decoding.retry_points(),
        decoding_holds,
    })
}

pub(crate) fn pulled_within(
    source: &mut dyn Decoded,
    room: &Rc<HeldRoom>,
) -> Result<(Option<Pieces>, SourceHolds), InputError> {
    let mut held = Some((Pieces::default(), room.nothing_taken()));
    let mut holds = SourceHolds::OF_A_WINDOW_SOURCE.at_most(SourceHolds {
        state: source.kept_bytes(),
        pulled_at_once: 0,
    });
    let mut fresh = Vec::new();
    while source.pull(&mut fresh)? {
        holds = holds.at_most(SourceHolds {
            state: source.kept_bytes(),
            pulled_at_once: u64::try_from(fresh.capacity()).unwrap_or(u64::MAX),
        });
        if let Some((pieces, taken)) = &mut held {
            pieces.extend_from_slice(&fresh);
            if !taken.covers_capacity(pieces.capacity()) {
                held = None;
            }
        }
        fresh.clear();
    }
    Ok((held.map(|(pieces, _)| pieces), holds))
}

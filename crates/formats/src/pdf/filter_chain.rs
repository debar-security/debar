use std::rc::Rc;

use debar_platform::input::InputError;

use crate::object::Object;
use crate::pdf::filters::{
    Decoded, HeldRoom, Resume, SourceFactory, StageOutcome, StageReport, pipeline, room_made_for,
};
use crate::pdf::object_streams::Decoding;
use crate::pdf::objects::Filter;
use crate::pulled::{Pull, PullFactory, Reading, WindowSource};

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
}

impl<'o> StreamWindow<'o> {
    pub fn new(document: Object<'o>, offset: u64, length: u64) -> Self {
        Self {
            document,
            offset,
            length,
            retry_points: Rc::from([]),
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

    pub fn resuming_at(self, retry_points: Vec<Option<u64>>) -> Self {
        Self {
            retry_points: retry_points.into(),
            ..self
        }
    }

    pub fn regenerating(&self, filters: &[Filter]) -> PullFactory<'o> {
        let window = self.clone();
        let filters = filters.to_vec();
        Box::new(move || -> Box<dyn Pull + 'o> { window.decoding(&filters, Reading::Again) })
    }

    pub fn decoded_again(&self, filters: &[Filter]) -> Decoding<'o> {
        let window = self.clone();
        let filters = filters.to_vec();
        Rc::new(move || window.decoding(&filters, Reading::Again))
    }
}

pub struct Measured {
    pub verdict: ChainVerdict,
    pub held: Option<Vec<u8>>,
    pub retry_points: Vec<Option<u64>>,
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
    let whole = pulled_within(decoding.output.as_mut(), &room)?;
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
    })
}

fn pulled_within(
    source: &mut dyn Pull,
    room: &Rc<HeldRoom>,
) -> Result<Option<Vec<u8>>, InputError> {
    let mut held = Some((Vec::new(), room.nothing_taken()));
    let mut fresh = Vec::new();
    while source.pull(&mut fresh)? {
        if let Some((bytes, taken)) = &mut held {
            if room_made_for(bytes, taken, fresh.len()) {
                bytes.append(&mut fresh);
            } else {
                held = None;
            }
        }
        fresh.clear();
    }
    Ok(held.map(|(mut bytes, _)| {
        bytes.shrink_to_fit();
        bytes
    }))
}

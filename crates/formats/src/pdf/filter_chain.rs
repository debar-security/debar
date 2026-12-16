use std::rc::Rc;

use debar_platform::input::ObjectBytes;

use crate::auxiliary_content::AuxiliaryKept;
use crate::byte_store::{Production, StoreError, released_unfinished, write_within};
use crate::context::ModuleContext;
use crate::module::ModuleError;
use crate::object::Object;
use crate::pdf::filters::{Pipeline, Resume, SourceFactory, StageOutcome, StageReport, pipeline};
use crate::pdf::objects::Filter;
use crate::pulled::{Pull, Reading, WindowSource};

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

    fn source<'s>(&self) -> SourceFactory<'s>
    where
        'o: 's,
    {
        let window = self.clone();
        Rc::new(move |reading| -> Box<dyn Pull + 's> {
            Box::new(WindowSource::new(
                window.document.clone(),
                window.offset,
                window.length,
                reading,
            ))
        })
    }

    pub fn decoding(&self, filters: &[Filter], reading: Reading) -> Box<dyn Pull + 'o> {
        pipeline(
            self.source(),
            filters,
            None,
            reading,
            &self.document.work(),
            Resume {
                retry_points: &self.retry_points,
                store: None,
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
}

pub struct Measured {
    pub verdict: ChainVerdict,
    pub kept: Option<Rc<dyn ObjectBytes>>,
    pub retry_points: Vec<Option<u64>>,
}

pub enum Keeping {
    APart,
    AnObjectStream(AuxiliaryKept),
}

pub fn measure(
    stream: &StreamWindow<'_>,
    filters: &[Filter],
    keeping: &mut Keeping,
    context: &ModuleContext,
) -> Result<Measured, ModuleError> {
    if filters.is_empty() {
        return Ok(Measured {
            verdict: verdict(&[]),
            kept: None,
            retry_points: Vec::new(),
        });
    }
    let mut decoding = pipeline(
        stream.source(),
        filters,
        context.room_to_decode(),
        Reading::First,
        &stream.document.work(),
        Resume {
            retry_points: &stream.retry_points,
            store: context.byte_store(),
        },
    );
    let production = produced_after_any_retry(&mut decoding, keeping, context)?;
    let reports: Vec<StageReport> = decoding.reports.iter().map(|report| report.get()).collect();
    let verdict = verdict(&reports);
    let kept = match (verdict.scanned, production) {
        (Content::Decoded { through, length }, Some(production))
            if through == filters.len() && production.length() == length =>
        {
            Some(production.finished())
        }
        (Content::Decoded { .. } | Content::Raw | Content::Nothing, production) => {
            if let Some(production) = production {
                released_unfinished(production);
            }
            None
        }
    };
    Ok(Measured {
        verdict,
        kept,
        retry_points: decoding.retry_points(),
    })
}

fn produced_after_any_retry(
    decoding: &mut Pipeline<'_>,
    keeping: &mut Keeping,
    context: &ModuleContext,
) -> Result<Option<Box<dyn Production>>, ModuleError> {
    let most_written_for_a_part = context.most_written_before_admission();
    let mut production: Option<Box<dyn Production>> = None;
    let mut fresh = Vec::new();
    while decoding.output.pull(&mut fresh)? {
        let producing = match production.as_mut() {
            Some(producing) => producing,
            None => production.insert(context.produce()?),
        };
        written(producing.as_mut(), &fresh, keeping, most_written_for_a_part)?;
        fresh.clear();
    }
    match decoding.store_failure() {
        Some(failure) => Err(ModuleError::Store(failure)),
        None => Ok(production),
    }
}

fn written(
    production: &mut dyn Production,
    bytes: &[u8],
    keeping: &mut Keeping,
    most_written_for_a_part: u64,
) -> Result<(), StoreError> {
    match keeping {
        Keeping::APart => write_within(production, bytes, most_written_for_a_part),
        Keeping::AnObjectStream(kept) => {
            let fits = kept.reserve_what_fits(ObjectBytes::length(bytes));
            let fits = usize::try_from(fits).unwrap_or(usize::MAX);
            production.write(bytes.get(..fits).unwrap_or_default())
        }
    }
}

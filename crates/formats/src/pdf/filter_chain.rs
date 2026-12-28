use std::rc::Rc;

use debar_matching::{ByteWork, WorkMeter};
use debar_platform::input::ObjectBytes;

use crate::auxiliary_content::AuxiliaryKept;
use crate::byte_store::{Production, StoreError, released_unfinished, write_within};
use crate::context::ModuleContext;
use crate::module::ModuleError;
use crate::object::Object;
use crate::pdf::ciphers::{Cipher, DecipheredSource};
use crate::pdf::filters::flate::KeptInflater;
use crate::pdf::filters::{
    Decoding, EndOfTheData, Resume, SourceFactory, StageOutcome, StageReport,
    as_the_reference_does, pipeline,
};
use crate::pdf::objects::Filter;
use crate::pdf::settled_reading::{Decoded, DoubtfulReading, Undone};
use crate::pdf::syntax::{FilterRead, StreamRead};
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
    pub first_filter_damaged: Option<usize>,
    pub ends: EndOfTheData,
    pub decoded_from: u64,
    pub refused_by: Option<usize>,
    pub is_refused_before_a_byte: bool,
}

fn end_of_the_data(reports: &[StageReport]) -> EndOfTheData {
    let data_is_left = |report: &StageReport| report.ends == EndOfTheData::BeforeDataLeftUndecoded;
    let lacks_its_mark = |report: &StageReport| report.ends == EndOfTheData::WithoutTheMarkItNeeds;
    if reports.iter().any(data_is_left) {
        EndOfTheData::BeforeDataLeftUndecoded
    } else if reports.iter().any(lacks_its_mark) {
        EndOfTheData::WithoutTheMarkItNeeds
    } else {
        reports
            .first()
            .map_or(EndOfTheData::WhereTheInputEnds, |report| report.ends)
    }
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
        refused_by: failed.then_some(decoded),
        is_refused_before_a_byte: failed
            && decoded == 0
            && reports.first().is_none_or(|report| report.produced == 0),
        decoded_from: reports.first().map_or(0, |report| report.decoded_from),
        ends: end_of_the_data(reports),
        first_filter_damaged: reports.iter().position(|report| report.cut_short_by_damage),
    }
}

#[derive(Clone)]
pub struct StreamWindow<'o> {
    pub document: Object<'o>,
    pub offset: u64,
    pub length: u64,
    retry_points: Option<Rc<[Option<u64>]>>,
    cipher: Option<Cipher>,
    kept_inflater: KeptInflater,
}

impl<'o> StreamWindow<'o> {
    pub fn new(document: Object<'o>, offset: u64, length: u64) -> Self {
        Self {
            document,
            offset,
            length,
            retry_points: None,
            cipher: None,
            kept_inflater: KeptInflater::default(),
        }
    }

    pub fn deciphered_with(self, cipher: Cipher) -> Self {
        Self {
            cipher: Some(cipher),
            ..self
        }
    }

    pub fn inflated_with(self, kept_inflater: KeptInflater) -> Self {
        Self {
            kept_inflater,
            ..self
        }
    }

    pub fn metered_by(self, work: &WorkMeter) -> Self {
        Self {
            document: self.document.read_again_and_metered_by(work.clone()),
            ..self
        }
    }

    pub const fn is_deciphered(&self) -> bool {
        self.cipher.is_some()
    }

    pub fn retry_points(&self) -> &[Option<u64>] {
        self.retry_points.as_deref().unwrap_or_default()
    }

    fn source(&self) -> SourceFactory<'o> {
        let window = self.clone();
        Rc::new(move |reading| {
            let stored: Box<dyn Pull + 'o> = Box::new(WindowSource::new(
                window.document.clone(),
                window.offset,
                window.length,
                reading,
            ));
            match window
                .cipher
                .filter(|cipher| !cipher.is_applied_where_each_crypt_filter_stands())
            {
                None => stored,
                Some(cipher) => Box::new(DecipheredSource::new(
                    stored,
                    &cipher,
                    window.document.work(),
                )),
            }
        })
    }

    pub fn decoding(&self, filters: &[Filter], reading: Reading) -> Box<dyn Pull + 'o> {
        self.decoded_by(&self.as_the_reference_does(filters), reading)
    }

    fn as_the_reference_does(&self, filters: &[Filter]) -> Vec<Decoding> {
        let mut decodings = as_the_reference_does(filters);
        if let Some(cipher) = self
            .cipher
            .filter(Cipher::is_applied_where_each_crypt_filter_stands)
        {
            for decoding in &mut decodings {
                if *decoding == Decoding::AsTheReferenceDoes(Filter::Crypt) {
                    *decoding = Decoding::Deciphering(cipher);
                }
            }
        }
        decodings
    }

    pub fn decoding_as_the_format_defines(
        &self,
        filters: &[FilterRead],
    ) -> Option<Box<dyn Pull + 'o>> {
        let are_all_decodable = decodable(filters.iter().map(|read| read.filter)) == filters.len();
        are_all_decodable.then(|| self.decoded_by(&decoding_of(filters), Reading::First))
    }

    fn decoded_by(&self, decodings: &[Decoding], reading: Reading) -> Box<dyn Pull + 'o> {
        pipeline(
            self.source(),
            decodings,
            None,
            reading,
            &self.document.work(),
            Resume {
                retry_points: self.retry_points(),
                kept_inflater: &self.kept_inflater,
                retry_memory: None,
            },
        )
        .output
    }

    pub fn resuming_at(self, retry_points: Vec<Option<u64>>) -> Self {
        Self {
            retry_points: (!retry_points.is_empty()).then(|| retry_points.into()),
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
        &stream.as_the_reference_does(filters),
        context.room_to_decode(),
        Reading::First,
        &stream.document.work(),
        Resume {
            retry_points: stream.retry_points(),
            kept_inflater: &stream.kept_inflater,
            retry_memory: Some(context.decoder_memory()),
        },
    );
    let mut production = context.produce()?;
    pulled_into(
        decoding.output.as_mut(),
        production.as_mut(),
        keeping,
        context.most_written_before_admission(),
    )?;
    let verdict = verdict(&decoding.reports());
    let kept = match verdict.scanned {
        Content::Decoded { through, length }
            if through == filters.len() && production.length() == length =>
        {
            Some(production.finished())
        }
        Content::Decoded { .. } | Content::Raw | Content::Nothing => {
            released_unfinished(production);
            None
        }
    };
    Ok(Measured {
        verdict,
        kept,
        retry_points: decoding.retry_points(),
    })
}

pub enum BytesRead {
    AsStored { offset: u64, length: u64 },
    Decoded(Rc<dyn ObjectBytes>),
    Nothing,
}

pub struct ReadByTheFormat {
    pub bytes: DoubtfulReading<BytesRead>,
    pub verdict: ChainVerdict,
}

fn decodable(filters: impl Iterator<Item = Filter>) -> usize {
    filters
        .take_while(|filter| {
            !matches!(
                filter,
                Filter::Dct | Filter::Fax | Filter::Jpx | Filter::Crypt | Filter::LzwLeftEncoded
            )
        })
        .count()
}

fn decoding_of(filters: &[FilterRead]) -> Vec<Decoding> {
    let decoded = decodable(filters.iter().map(|read| read.filter));
    filters
        .iter()
        .take(decoded)
        .flat_map(|read| {
            [
                Some(Decoding::AsTheFormatDefines(read.filter)),
                read.prediction.map(Decoding::Prediction),
            ]
        })
        .flatten()
        .collect()
}

pub fn read_as_the_format_defines(
    stream: &StreamWindow<'_>,
    read: &StreamRead,
    context: &ModuleContext,
) -> Result<ReadByTheFormat, ModuleError> {
    let decodings = decoding_of(&read.dictionary.filters);
    let (bytes, verdict) = if decodings.is_empty() && !stream.is_deciphered() {
        let as_stored = BytesRead::AsStored {
            offset: stream.offset,
            length: stream.length,
        };
        (as_stored, verdict(&[]))
    } else {
        decoded_beyond_the_reference(stream, &decodings, context)?
    };
    let decoded = Decoded {
        filters: if verdict.refused_by.is_some() || verdict.first_filter_damaged.is_some() {
            Undone::NotEveryFilter
        } else {
            Undone::EveryFilter
        },
        ends: verdict.ends,
    };
    Ok(ReadByTheFormat {
        bytes: DoubtfulReading::of(bytes).settled_by(read, decoded),
        verdict,
    })
}

fn decoded_beyond_the_reference(
    stream: &StreamWindow<'_>,
    decodings: &[Decoding],
    context: &ModuleContext,
) -> Result<(BytesRead, ChainVerdict), ModuleError> {
    let mut decoding = pipeline(
        stream.source(),
        decodings,
        context.largest_file(),
        Reading::First,
        &stream.document.work(),
        Resume {
            retry_points: stream.retry_points(),
            kept_inflater: &stream.kept_inflater,
            retry_memory: None,
        },
    );
    let decoded_by_every_filter =
        kept_beyond_the_reference(decoding.output.as_mut(), &stream.document.work(), context)?;
    let verdict = verdict(&decoding.reports());
    let bytes = match verdict.scanned {
        Content::Decoded { through, .. } if through == decodings.len() => {
            BytesRead::Decoded(decoded_by_every_filter)
        }
        Content::Decoded { through, .. } => {
            drop(decoded_by_every_filter);
            let mut again =
                stream.decoded_by(decodings.get(..through).unwrap_or_default(), Reading::Again);
            BytesRead::Decoded(kept_beyond_the_reference(
                again.as_mut(),
                &stream.document.work(),
                context,
            )?)
        }
        Content::Raw if decodings.is_empty() => BytesRead::Decoded(decoded_by_every_filter),
        Content::Raw | Content::Nothing => BytesRead::Nothing,
    };
    Ok((bytes, verdict))
}

fn kept_beyond_the_reference(
    source: &mut dyn Pull,
    work: &WorkMeter,
    context: &ModuleContext,
) -> Result<Rc<dyn ObjectBytes>, ModuleError> {
    let mut production = context.produce_beyond_the_reference()?;
    match pulled_into(source, production.as_mut(), &mut Keeping::APart, u64::MAX) {
        Ok(_) => Ok(production.finished()),
        Err(error) => {
            let made_for_nothing = production.length();
            work.charge_bytes_within_the_budget(
                ByteWork::PassedBetweenPdfFilters,
                made_for_nothing,
            )?;
            released_unfinished(production);
            Err(error)
        }
    }
}

pub fn pulled_into(
    source: &mut dyn Pull,
    production: &mut dyn Production,
    keeping: &mut Keeping,
    most_written_for_a_part: u64,
) -> Result<u64, ModuleError> {
    let mut length = 0u64;
    let mut fresh = Vec::new();
    while source.pull(&mut fresh)? {
        length = length.saturating_add(ObjectBytes::length(fresh.as_slice()));
        written(production, &fresh, keeping, most_written_for_a_part)?;
        fresh.clear();
    }
    Ok(length)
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

pub fn deciphered_length(stream: &StreamWindow<'_>) -> Result<u64, ModuleError> {
    let mut deciphering = stream.decoding(&[], Reading::First);
    let mut length = 0u64;
    let mut fresh = Vec::new();
    while deciphering.pull(&mut fresh)? {
        length = length.saturating_add(ObjectBytes::length(fresh.as_slice()));
        fresh.clear();
    }
    Ok(length)
}

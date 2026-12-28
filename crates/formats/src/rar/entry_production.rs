use std::rc::Rc;

use debar_image::FoundBy;
use debar_platform::input::ObjectBytes;

use crate::byte_store::{Production, StoreError};
use crate::context::ModuleContext;
use crate::limits::Limit;
use crate::module::ModuleError;
use crate::object::Object;
use crate::rar::comment_text::ContentExtent;
use crate::rar::content_check::{CheckBeingMade, ListedCheck};
use crate::rar::extraction_proof::proof_is_wanted;
use crate::rar::headers::CommentCharacters;
use crate::rar::rar5_filters::Emit;

pub struct Decoded {
    pub bytes: Option<Rc<dyn ObjectBytes>>,
    pub limits: Vec<Limit>,
    pub digest: Option<Digest>,
    pub larger_than_its_room: Option<u64>,
    pub produced: u64,
    pub read: Reading,
}

pub struct DecodedComment {
    pub text: Option<Vec<u8>>,
    pub check_holds: bool,
    pub limits: Vec<Limit>,
    pub dropped_by_the_reference: bool,
    pub extent: ContentExtent,
    pub whole: WholeComment,
    pub read: Reading,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Reading {
    pub packed_bytes: u64,
    pub more_than_declared: bool,
}

impl Decoded {
    pub const fn left_out_under(limits: Vec<Limit>) -> Self {
        Self {
            bytes: None,
            limits,
            digest: None,
            larger_than_its_room: None,
            produced: 0,
            read: Reading {
                packed_bytes: 0,
                more_than_declared: false,
            },
        }
    }
}

impl DecodedComment {
    pub const fn left_out_under(limits: Vec<Limit>) -> Self {
        Self {
            text: None,
            check_holds: false,
            limits,
            dropped_by_the_reference: false,
            extent: ContentExtent::new(),
            whole: WholeComment::NotWanted,
            read: Reading {
                packed_bytes: 0,
                more_than_declared: false,
            },
        }
    }
}

pub enum WholeComment {
    NotWanted,
    Refused(Limit),
    Kept(Rc<dyn ObjectBytes>),
}

impl WholeComment {
    pub fn is_left_out_whatever_room_it_has(&self, context: &ModuleContext) {
        if let (Self::Refused(Limit::ExtraSize), Some(memory)) =
            (self, context.reading_beyond_the_reference())
        {
            memory.a_refusal_is_answered();
        }
    }
}

pub enum WholeCommentBeingKept {
    NotWanted,
    Refused(Limit),
    Kept(Box<dyn Production>),
}

impl WholeCommentBeingKept {
    pub fn started(context: &ModuleContext) -> Result<Self, ModuleError> {
        if context.accounts().is_none() {
            return Ok(Self::NotWanted);
        }
        match context.produce_beyond_the_reference() {
            Ok(production) => Ok(Self::Kept(production)),
            Err(StoreError::Refused(limit)) => Ok(Self::Refused(limit)),
            Err(fault) => Err(fault.into()),
        }
    }

    pub fn take(&mut self, bytes: &[u8]) -> Result<(), ModuleError> {
        let Self::Kept(production) = self else {
            return Ok(());
        };
        match production.write(bytes) {
            Ok(()) => Ok(()),
            Err(StoreError::Refused(limit)) => {
                *self = Self::Refused(limit);
                Ok(())
            }
            Err(fault) => Err(fault.into()),
        }
    }

    pub fn finished(self) -> WholeComment {
        match self {
            Self::NotWanted => WholeComment::NotWanted,
            Self::Refused(limit) => WholeComment::Refused(limit),
            Self::Kept(production) => WholeComment::Kept(production.finished()),
        }
    }
}

pub struct DecodingDone {
    pub named: Option<Limit>,
    pub read: Reading,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Digest {
    pub produced: u64,
    pub check_holds: Option<bool>,
}

#[derive(Debug, Clone, Copy)]
pub struct Wanted {
    pub most_kept: Option<u64>,
    pub found_by: FoundBy,
    pub listed_check: Option<ListedCheck>,
}

#[derive(Debug, Clone, Copy)]
pub struct CommentWanted {
    pub characters: CommentCharacters,
    pub listed_check: Option<ListedCheck>,
}

pub fn produced(
    packed: &Object<'_>,
    mut limits: Vec<Limit>,
    file: Wanted,
    context: &mut ModuleContext,
    decode: impl FnOnce(&mut Emit<'_>) -> Result<DecodingDone, ModuleError>,
) -> Result<Decoded, ModuleError> {
    let Wanted {
        most_kept,
        found_by,
        listed_check,
    } = file;
    let digested = proof_is_wanted(found_by, context) || context.records_wanted();
    let work = packed.work();
    let mut check = listed_check
        .filter(|listed| context.records_wanted() || matches!(listed, ListedCheck::Crc32(_)))
        .filter(|_| digested)
        .map(|listed| CheckBeingMade::against(listed, &work))
        .transpose()?;
    let room = most_kept.unwrap_or(u64::MAX);
    let mut production = match found_by {
        FoundBy::TheReference => context.produce()?,
        FoundBy::DebarAlone => context.produce_beyond_the_reference()?,
    };
    let mut produced = 0u64;
    let mut refused_by_the_store = None;
    let mut sink = |bytes: &[u8]| -> Result<(), ModuleError> {
        if let Some(check) = &mut check {
            check.take(bytes, &work)?;
        }
        let kept = room.saturating_sub(produced);
        produced = produced.saturating_add(u64::try_from(bytes.len()).unwrap_or(u64::MAX));
        let kept = bytes
            .get(..usize::try_from(kept).unwrap_or(usize::MAX).min(bytes.len()))
            .unwrap_or_default();
        if refused_by_the_store.is_none() && !kept.is_empty() {
            match production.write(kept) {
                Err(StoreError::Refused(limit)) => refused_by_the_store = Some(limit),
                written => written?,
            }
        }
        Ok(())
    };
    let named = decode(&mut sink);
    let finished = production.finished();
    if let Some(limit) = refused_by_the_store {
        match found_by {
            FoundBy::TheReference => context.reached(limit),
            FoundBy::DebarAlone => context.reached_beyond_the_reference(limit),
        }
    }
    let DecodingDone { named, read } = named?;
    if let Some(limit) = named {
        limits.push(limit);
    }
    let larger_than_its_room = (produced > room).then_some(produced);
    let bytes =
        (finished.length() > 0 && refused_by_the_store.is_none() && larger_than_its_room.is_none())
            .then_some(finished);
    let digest = digested.then(|| Digest {
        produced,
        check_holds: check.map(CheckBeingMade::holds),
    });
    Ok(Decoded {
        bytes,
        limits,
        digest,
        larger_than_its_room,
        produced,
        read,
    })
}

pub fn larger_than_the_room(context: &ModuleContext) -> Limit {
    match (context.largest_file(), context.scan_bytes_left()) {
        (Some(largest), Some(left)) if left < largest => Limit::LargestScan,
        (None, Some(_)) => Limit::LargestScan,
        _ => Limit::LargestFile,
    }
}

pub fn not_negative(size: u64) -> u64 {
    if i64::try_from(size).is_ok() { size } else { 0 }
}

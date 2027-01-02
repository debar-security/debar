use std::rc::Rc;

use debar_platform::input::{InputError, ObjectBytes};

use crate::accounts::WhereItLies;
use crate::context::ModuleContext;
use crate::egg::as_the_format_states_it::{self as stated, Bytes, Stated};
use crate::egg::as_the_reference_reads_it::{self as listed, Step};
use crate::egg::block_decoding::{
    BlockEnd, BlockOutcome, MethodOfTheReference, STORED, as_the_format_states_it,
    as_the_reference_decodes_it,
};
use crate::egg::records::Block;
use crate::kept_output::KeptOutput;
use crate::limits::Limit;
use crate::module::ModuleError;
use crate::object::Object;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct BlockTotals {
    pub count: u64,
    pub packed: u64,
    pub unpacked: u64,
    pub some_method_is_beyond_the_reference: bool,
}

impl BlockTotals {
    pub const fn add(&mut self, block: &Block) {
        self.some_method_is_beyond_the_reference |= MethodOfTheReference::of(block).is_none();
        self.count = self.count.saturating_add(1);
        self.packed = self.packed.saturating_add(block.packed);
        self.unpacked = self.unpacked.saturating_add(block.unpacked);
    }
}

pub struct Assembled {
    pub kept: Rc<dyn ObjectBytes>,
    pub lies: WhereItLies,
    pub each_block_is_proved: bool,
}

pub struct ReadByTheReference {
    pub given: Given,
    pub leaves_bytes_out: bool,
}

pub enum Given {
    Nothing,
    Refused(Limit),
    Assembled(Assembled),
}

pub fn as_the_reference_reads_them(
    archive: &Object<'_>,
    blocks_at: listed::Place,
    context: &ModuleContext,
) -> Result<ReadByTheReference, ModuleError> {
    let mut output = KeptOutput::into(context.produce())?;
    let mut lies = WhereItLies::noted_in(context.accounts());
    let mut each_block_is_proved = true;
    let mut leaves_bytes_out = false;
    let mut place = blocks_at;
    loop {
        let (step, next) = listed::step_at(archive, place)?;
        place = next;
        let block = match step {
            Step::Block(block) => block,
            Step::Comment(_) => continue,
            Step::File(_) | Step::TheEnd | Step::GivenUp => break,
        };
        if block.method == STORED && block.packed != block.unpacked {
            each_block_is_proved = false;
            leaves_bytes_out = true;
            continue;
        }
        let decoded = match MethodOfTheReference::of(&block) {
            Some(method) => as_the_reference_decodes_it(archive, &block, method, &mut |bytes| {
                output.write(bytes)
            })?,
            None => None,
        };
        let Some(decoded) = decoded
            .filter(|decoded| decoded.end != BlockEnd::RefusedAtItsStart && output.length() > 0)
        else {
            output.dropped();
            return Ok(ReadByTheReference {
                given: Given::Nothing,
                leaves_bytes_out: true,
            });
        };
        leaves_bytes_out |= decoded.end == BlockEnd::WithoutItsLastBytes;
        each_block_is_proved &= decoded.gives_its_listed_bytes;
        lies.read_on_from(decoded.read);
    }
    let given = match output.refused() {
        Some(limit) => Given::Refused(limit),
        None => match output.length() {
            0 => {
                output.dropped();
                Given::Nothing
            }
            _ => output.finished().map_or(Given::Nothing, |kept| {
                Given::Assembled(Assembled {
                    kept,
                    lies,
                    each_block_is_proved,
                })
            }),
        },
    };
    Ok(ReadByTheReference {
        given,
        leaves_bytes_out,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unproved {
    TakenToo,
    LeftOut,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpTo {
    TheFirstUnprovedBlock,
    TheLastBlock,
}

pub struct AsStated {
    pub assembled: Option<Assembled>,
    pub proved_to_hold_no_bytes: Option<WhereItLies>,
    pub left_out: Option<Limit>,
}

pub fn as_the_format_states_them(
    archive: &Object<'_>,
    blocks_at: stated::Place,
    unproved: Unproved,
    up_to: UpTo,
    context: &ModuleContext,
) -> Result<AsStated, ModuleError> {
    let read = Assembling {
        archive,
        blocks_at,
        unproved,
        up_to,
    };
    match read.with(Checked::AsItIsWritten, context)? {
        Some(assembled) => Ok(assembled),
        None => read
            .with(Checked::BeforeItIsWritten, context)?
            .map_or_else(|| Ok(AsStated::nothing_under(Limit::DamagedStructure)), Ok),
    }
}

impl AsStated {
    const fn nothing_under(limit: Limit) -> Self {
        Self {
            assembled: None,
            proved_to_hold_no_bytes: None,
            left_out: Some(limit),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Checked {
    AsItIsWritten,
    BeforeItIsWritten,
}

struct Assembling<'a, 'o> {
    archive: &'a Object<'o>,
    blocks_at: stated::Place,
    unproved: Unproved,
    up_to: UpTo,
}

impl Assembling<'_, '_> {
    fn with(
        &self,
        checked: Checked,
        context: &ModuleContext,
    ) -> Result<Option<AsStated>, ModuleError> {
        let mut output = KeptOutput::into(context.produce_beyond_the_reference())?;
        let mut lies = WhereItLies::noted_in(context.accounts());
        let mut left_out = None;
        let mut each_block_is_proved = true;
        let mut place = self.blocks_at;
        while let Some(StatedBlock { block, bytes, next }) = next_block(self.archive, place)? {
            place = next;
            if let Some(limit) = output.refused() {
                return Ok(Some(AsStated::nothing_under(
                    context.limit_of_extra_content(limit),
                )));
            }
            let outcome = match self.left_out_unwritten(&block, bytes, checked, context)? {
                Some(limit) => BlockOutcome::LeftOutUnder(limit),
                None => self.decoded(&block, context, &mut |bytes| output.write(bytes))?,
            };
            let decoded = match outcome {
                BlockOutcome::Decoded(decoded) => decoded,
                BlockOutcome::LeftOutUnder(limit) => {
                    left_out = left_out.or(Some(limit));
                    each_block_is_proved = false;
                    match self.up_to {
                        UpTo::TheFirstUnprovedBlock => break,
                        UpTo::TheLastBlock => continue,
                    }
                }
            };
            if !decoded.gives_its_listed_bytes {
                if self.unproved == Unproved::LeftOut {
                    output.dropped();
                    return Ok(None);
                }
                left_out = left_out.or(Some(Limit::DamagedStructure));
                each_block_is_proved = false;
            }
            lies.read_on_from(decoded.read);
        }
        if let Some(limit) = output.refused() {
            return Ok(Some(AsStated::nothing_under(
                context.limit_of_extra_content(limit),
            )));
        }
        if output.length() == 0 {
            output.dropped();
            return Ok(Some(AsStated {
                assembled: None,
                proved_to_hold_no_bytes: each_block_is_proved.then_some(lies),
                left_out,
            }));
        }
        Ok(Some(AsStated {
            assembled: output.finished().map(|kept| Assembled {
                kept,
                lies,
                each_block_is_proved,
            }),
            proved_to_hold_no_bytes: None,
            left_out,
        }))
    }

    fn left_out_unwritten(
        &self,
        block: &Block,
        bytes: Bytes,
        checked: Checked,
        context: &ModuleContext,
    ) -> Result<Option<Limit>, ModuleError> {
        if bytes == Bytes::InsideAnUnreadableRecord {
            return Ok(Some(Limit::DamagedStructure));
        }
        if self.unproved == Unproved::TakenToo {
            return Ok(None);
        }
        if block.is_cut_short_in(self.archive) {
            return Ok(Some(Limit::DamagedStructure));
        }
        Ok(match checked {
            Checked::AsItIsWritten => None,
            Checked::BeforeItIsWritten => match self.decoded(block, context, &mut |_| Ok(()))? {
                BlockOutcome::Decoded(decoded) if decoded.gives_its_listed_bytes => None,
                BlockOutcome::Decoded(_) => Some(Limit::DamagedStructure),
                BlockOutcome::LeftOutUnder(limit) => Some(limit),
            },
        })
    }

    fn decoded(
        &self,
        block: &Block,
        context: &ModuleContext,
        take: &mut dyn FnMut(&[u8]) -> Result<(), ModuleError>,
    ) -> Result<BlockOutcome, ModuleError> {
        as_the_format_states_it(self.archive, block, context, take)
    }
}

pub struct StatedBlock {
    pub block: Block,
    pub bytes: Bytes,
    pub next: stated::Place,
}

pub fn next_block(
    archive: &Object<'_>,
    from: stated::Place,
) -> Result<Option<StatedBlock>, InputError> {
    let mut place = from;
    while let Some(step) = stated::step_at(archive, place)? {
        place = step.next;
        match step.stated {
            Stated::Block { block, bytes } => {
                return Ok(Some(StatedBlock {
                    block,
                    bytes,
                    next: place,
                }));
            }
            Stated::Comment { .. } | Stated::TheFileIsEncrypted | Stated::SeveralVolumes => {}
            Stated::File(_) | Stated::TheEnd | Stated::Unreadable(_) => break,
        }
    }
    Ok(None)
}

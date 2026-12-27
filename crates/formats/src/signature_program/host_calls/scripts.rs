use debar_image::{Arguments, ScriptCall};
use debar_matching::PageStep;

use super::super::work_of_a_run::{ByteWork, CountedAsScanWork};
use super::super::{Run, RunStop, ScriptsOfARun, malformed, stopped_by_the_store};
use super::pipes::PipeNumber;
use super::{CONTENT_WRITE_WORK, FAILED, integer};
use crate::decoder_history::{DecoderMemory, HistoryCharged};
use crate::html::{
    BYTES_LOOKED_AT_BEHIND_A_PIECE, Output, Ready, Script, ScriptBounds, ScriptEnd, ViewWork,
    Written,
};
use crate::limits::Limit;
use crate::program_content::Admitted;

const SCRIPT_CALL_WORK: u64 = 2;
const PIECE_READ_WORK: u64 = 6;
const FIRST_SCRIPT_WORK: u64 = 40;
const PIECE_BYTES: u32 = 4_096;
const BYTES_LOOKED_AT_BEFORE_A_PIECE: usize = 1;
const SCRIPT_STATE_BYTES: u64 = 96;
const SCRIPT_ITSELF_BYTES: u64 = 1_024;
const _: () = assert!(size_of::<Script>() <= 1_024);
const _: () = assert!(3 * size_of::<ScriptOnAPipe>() <= 96);

pub struct Scripts {
    bounds: ScriptsOfARun,
    memory: DecoderMemory,
    begun: Option<Box<ScriptsBegun>>,
}

struct ScriptsBegun {
    scripts: Vec<ScriptOnAPipe>,
    text: Output,
    text_left_out: bool,
    window: Vec<u8>,
    view_work: ViewWork,
    counted: CountedAsScanWork,
    held: HistoryCharged,
}

struct ScriptOnAPipe {
    pipe: PipeNumber,
    stage: Stage,
}

enum Stage {
    NotRead,
    Read(ScriptHeld),
    LeftOut,
    Finished,
}

struct ScriptHeld {
    script: Box<Script>,
    bytes: u64,
}

struct Room {
    bytes: u64,
    ends_with: Limit,
}

impl Scripts {
    pub const fn within(bounds: ScriptsOfARun, memory: DecoderMemory) -> Self {
        Self {
            bounds,
            memory,
            begun: None,
        }
    }

    fn room_beside(&self, held_by_all: u64, held_by_others: u64) -> Room {
        let of_the_decoders = self
            .memory
            .room_left()
            .saturating_add(held_by_all)
            .saturating_sub(held_by_others);
        let of_the_scripts = self
            .bounds
            .most_held
            .unwrap_or(u64::MAX)
            .saturating_sub(held_by_others);
        let (bytes, ends_with) = if of_the_scripts <= of_the_decoders {
            (of_the_scripts, Limit::ScriptMemory)
        } else {
            (of_the_decoders, Limit::LargestDecoderHistory)
        };
        Room {
            bytes: bytes.saturating_sub(SCRIPT_ITSELF_BYTES),
            ends_with,
        }
    }
}

pub fn answered(
    run: &mut Run<'_>,
    call: ScriptCall,
    arguments: Arguments<'_>,
) -> Result<u32, RunStop> {
    run.charge_work(SCRIPT_CALL_WORK)?;
    let given = integer(run, arguments, 0)?;
    if matches!(call, ScriptCall::BeginScript) {
        return begin_a_script(run, given);
    }
    let Some(mut begun) = run.scripts.begun.take() else {
        return Ok(FAILED);
    };
    let answer = match begun.not_finished(given) {
        None => Ok(FAILED),
        Some(at) => match call {
            ScriptCall::FinishScript => finish_a_script(run, &mut begun, at),
            ScriptCall::BeginScript | ScriptCall::ReadScript => {
                read_what_is_unread(run, &mut begun, at)
            }
        },
    };
    run.scripts.begun = Some(begun);
    answer
}

fn begin_a_script(run: &mut Run<'_>, pipe: u32) -> Result<u32, RunStop> {
    let Some(pipe) = run.pipe(pipe) else {
        return Ok(FAILED);
    };
    run.memory.hold(SCRIPT_STATE_BYTES)?;
    if run.scripts.begun.is_none() {
        run.charge_work(FIRST_SCRIPT_WORK)?;
        run.scripts.begun = Some(Box::new(ScriptsBegun::none_yet(run)));
    }
    let begun = run.scripts.begun.as_mut().ok_or_else(malformed)?;
    let number = u32::try_from(begun.scripts.len()).map_err(|_| malformed())?;
    begun.scripts.push(ScriptOnAPipe {
        pipe,
        stage: Stage::NotRead,
    });
    Ok(number)
}

fn read_what_is_unread(
    run: &mut Run<'_>,
    begun: &mut ScriptsBegun,
    at: usize,
) -> Result<u32, RunStop> {
    let pipe = begun.scripts.get(at).ok_or_else(malformed)?.pipe;
    let unread = run.unread_in(pipe);
    if unread == 0 || run.content.admits_scripts(u64::from(unread))? == Admitted::PastALimit {
        return Ok(FAILED);
    }
    run.work.allow_what_is_left(&mut begun.counted);
    if let Some(held) = begun.taken_out(run, at) {
        let stage = read_into(run, begun, held, pipe, unread)?;
        begun.scripts.get_mut(at).ok_or_else(malformed)?.stage = stage;
    }
    run.pipe_was_read(pipe, unread);
    Ok(0)
}

fn read_into(
    run: &mut Run<'_>,
    begun: &mut ScriptsBegun,
    held: ScriptHeld,
    pipe: PipeNumber,
    unread: u32,
) -> Result<Stage, RunStop> {
    let ScriptHeld { mut script, bytes } = held;
    let held_by_others = begun.held.bytes().saturating_sub(bytes);
    let room = run.scripts.room_beside(begun.held.bytes(), held_by_others);
    script.most_held = Some(room.bytes);
    begun.window.clear();
    let mut read_from_the_pipe = 0u32;
    let mut at = 0usize;
    while read_from_the_pipe < unread {
        let piece = unread.saturating_sub(read_from_the_pipe).min(PIECE_BYTES);
        let filled = begun.window.len();
        begun
            .window
            .resize(filled.saturating_add(length_of(piece)?), 0);
        run.charge_work(PIECE_READ_WORK)?;
        run.read_from_pipe(
            pipe,
            read_from_the_pipe,
            begun.window.get_mut(filled..).ok_or_else(malformed)?,
        )?;
        read_from_the_pipe = read_from_the_pipe.saturating_add(piece);
        let end = if read_from_the_pipe == unread {
            begun.window.len()
        } else {
            begun
                .window
                .len()
                .saturating_sub(BYTES_LOOKED_AT_BEHIND_A_PIECE)
        };
        at = script.read_part_of(&begun.window, at..end);
        begun.settle(run)?;
        if script.left_out_for_its_memory {
            begun.held.is_now(held_by_others);
            run.content.a_script_reached(room.ends_with)?;
            return Ok(Stage::LeftOut);
        }
        let read_and_not_looked_back_at = at.saturating_sub(BYTES_LOOKED_AT_BEFORE_A_PIECE);
        begun.window.drain(..read_and_not_looked_back_at);
        at = at.saturating_sub(read_and_not_looked_back_at);
    }
    let bytes = script
        .most_held_to_its_end()
        .saturating_add(SCRIPT_ITSELF_BYTES);
    begun.held.is_now(held_by_others.saturating_add(bytes));
    Ok(Stage::Read(ScriptHeld { script, bytes }))
}

fn finish_a_script(run: &mut Run<'_>, begun: &mut ScriptsBegun, at: usize) -> Result<u32, RunStop> {
    if run.content.admits_one_more_finished_script()? == Admitted::PastALimit {
        return Ok(FAILED);
    }
    run.work.allow_what_is_left(&mut begun.counted);
    let held = begun.taken_out(run, at);
    begun.scripts.get_mut(at).ok_or_else(malformed)?.stage = Stage::Finished;
    let Some(ScriptHeld { mut script, bytes }) = held else {
        return Ok(0);
    };
    let held_by_others = begun.held.bytes().saturating_sub(bytes);
    if !begun.text_left_out {
        let room = run.scripts.room_beside(begun.held.bytes(), held_by_others);
        script.most_held = Some(room.bytes);
        match script.finish() {
            ScriptEnd::Finished(mut finished) => {
                begun.settle(run)?;
                if finished.cut_by_the_decoding_allowance {
                    run.content
                        .a_script_reached(Limit::MostDecodedScriptBytes)?;
                }
                begun
                    .held
                    .is_now(held_by_others.saturating_add(finished.held));
                while !begun.text_left_out
                    && finished.writer.write_a_piece(&mut begun.text) == Written::InPart
                {
                    begun.hand_on_what_is_written(run)?;
                }
                begun.hand_on_what_is_written(run)?;
            }
            ScriptEnd::LeftOutForItsMemory { .. } => {
                begun.settle(run)?;
                run.content.a_script_reached(room.ends_with)?;
            }
        }
    }
    begun.held.is_now(held_by_others);
    Ok(0)
}

impl ScriptsBegun {
    fn none_yet(run: &Run<'_>) -> Self {
        let counted = run.work.counted_as_scan_work();
        let view_work = ViewWork::charged_to(counted.meter.clone());
        Self {
            scripts: Vec::new(),
            text: Output::new(view_work.clone()),
            text_left_out: false,
            window: Vec::new(),
            view_work,
            counted,
            held: run.scripts.memory.nothing_charged(),
        }
    }

    fn not_finished(&self, number: u32) -> Option<usize> {
        let at = usize::try_from(number).ok()?;
        let script = self.scripts.get(at)?;
        (!matches!(script.stage, Stage::Finished)).then_some(at)
    }

    fn taken_out(&mut self, run: &Run<'_>, at: usize) -> Option<ScriptHeld> {
        let stage = &mut self.scripts.get_mut(at)?.stage;
        match std::mem::replace(stage, Stage::LeftOut) {
            Stage::NotRead => {
                self.view_work.take(PageStep::ScriptStarted, 1);
                let bounds = ScriptBounds {
                    decoding_allowance: run.scripts.bounds.most_decoded_bytes_of_one,
                    most_held: None,
                };
                Some(ScriptHeld {
                    script: Box::new(Script::new(bounds, self.view_work.clone())),
                    bytes: 0,
                })
            }
            Stage::Read(held) => Some(held),
            Stage::LeftOut | Stage::Finished => None,
        }
    }

    fn settle(&mut self, run: &mut Run<'_>) -> Result<(), RunStop> {
        let paid = self.view_work.paid();
        run.work.settle(&mut self.counted)?;
        Ok(paid?)
    }

    fn hand_on_what_is_written(&mut self, run: &mut Run<'_>) -> Result<(), RunStop> {
        if run.content.admits_scripts(self.text.length())? == Admitted::PastALimit {
            self.text_left_out = true;
            run.content.leave_out_the_scripts();
            return Ok(());
        }
        let written = self.text.ready(Ready::Every);
        run.charge_work(CONTENT_WRITE_WORK)?;
        run.charge_bytes(ByteWork::Copy, widened(written.len()))?;
        run.content
            .write_scripts(written)
            .map_err(stopped_by_the_store)?;
        self.text.let_go_of(Ready::Every);
        self.settle(run)
    }
}

fn length_of(piece: u32) -> Result<usize, RunStop> {
    usize::try_from(piece).map_err(|_| malformed())
}

fn widened(length: usize) -> u64 {
    u64::try_from(length).unwrap_or(u64::MAX)
}

use std::collections::VecDeque;
use std::rc::Rc;

use debar_image::{Arguments, ScriptCall};
use debar_matching::PageStep;
use debar_platform::input::ObjectBytes;

use super::super::work_of_a_run::{ByteWork, CountedAsScanWork, WorkOfARun};
use super::super::{Run, RunStop, ScriptsOfARun, malformed};
use super::pipes::PipeNumber;
use super::{CONTENT_WRITE_WORK, FAILED, integer};
use crate::byte_store::{ByteStore, StoreError, released_unfinished};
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
const TEXT_PIECE_BYTES: usize = 64 * 1024;
const TEXT_PIECE_HELD_BYTES: u64 = 64 * 1024 + 128;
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
    being_written: Output,
    finished: FinishedScripts,
    writes_no_more: bool,
    window: Vec<u8>,
    view_work: ViewWork,
    counted: CountedAsScanWork,
    held_open: HistoryCharged,
}

pub struct FinishedScripts {
    pieces: VecDeque<Vec<u8>>,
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

    pub fn settle_what_is_owed(&mut self, work: &mut WorkOfARun<'_>) -> Result<(), RunStop> {
        self.begun
            .as_mut()
            .map_or(Ok(()), |begun| begun.settle(work))
    }

    pub fn finished(&mut self) -> Option<FinishedScripts> {
        self.begun
            .take()
            .map(|begun| begun.finished)
            .filter(|finished| !finished.pieces.is_empty())
    }

    fn room_for_the_text(&self) -> Room {
        Room {
            bytes: self.memory.room_left(),
            ends_with: Limit::LargestDecoderHistory,
        }
    }

    fn room_for_a_script(&self, held_open: u64, held_by_it: u64) -> Room {
        let of_the_decoders = self.memory.room_left().saturating_add(held_by_it);
        let of_the_scripts = self
            .bounds
            .most_held
            .unwrap_or(u64::MAX)
            .saturating_sub(held_open.saturating_sub(held_by_it));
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
    let open_beside_it = begun.held_open.bytes().saturating_sub(bytes);
    let room = run
        .scripts
        .room_for_a_script(begun.held_open.bytes(), bytes);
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
        begun.settle(&mut run.work)?;
        if script.left_out_for_its_memory {
            begun.held_open.is_now(open_beside_it);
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
    begun.held_open.is_now(open_beside_it.saturating_add(bytes));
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
    let open_beside_it = begun.held_open.bytes().saturating_sub(bytes);
    if !begun.writes_no_more {
        let room = run
            .scripts
            .room_for_a_script(begun.held_open.bytes(), bytes);
        script.most_held = Some(room.bytes);
        let ended = script.finish();
        begun.settle(&mut run.work)?;
        match ended {
            ScriptEnd::Finished(mut script) => {
                if script.cut_by_the_decoding_allowance {
                    run.content
                        .a_script_reached(Limit::MostDecodedScriptBytes)?;
                }
                begun
                    .held_open
                    .is_now(open_beside_it.saturating_add(script.held));
                while script.writer.write_a_piece(&mut begun.being_written) == Written::InPart
                    && !begun.writes_no_more
                {
                    begun.keep_what_is_written(run)?;
                }
                begun.keep_what_is_written(run)?;
            }
            ScriptEnd::LeftOutForItsMemory { .. } => {
                run.content.a_script_reached(room.ends_with)?;
            }
        }
    }
    begun.held_open.is_now(open_beside_it);
    Ok(0)
}

impl ScriptsBegun {
    fn none_yet(run: &Run<'_>) -> Self {
        let counted = run.work.counted_as_scan_work();
        let view_work = ViewWork::charged_to(counted.meter.clone());
        Self {
            scripts: Vec::new(),
            being_written: Output::new(view_work.clone()),
            finished: FinishedScripts::none_yet(run.scripts.memory.nothing_charged()),
            writes_no_more: false,
            window: Vec::new(),
            view_work,
            counted,
            held_open: run.scripts.memory.nothing_charged(),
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

    fn settle(&mut self, work: &mut WorkOfARun<'_>) -> Result<(), RunStop> {
        let paid = self.view_work.paid();
        work.settle(&mut self.counted)?;
        Ok(paid?)
    }

    fn keep_what_is_written(&mut self, run: &mut Run<'_>) -> Result<(), RunStop> {
        if self.writes_no_more {
            return Ok(());
        }
        if run.content.admits_scripts(self.being_written.length())? == Admitted::PastALimit {
            self.writes_no_more = true;
            self.finished.forget();
            return Ok(());
        }
        let room = run.scripts.room_for_the_text();
        let written = self.being_written.ready(Ready::Every);
        run.charge_work(CONTENT_WRITE_WORK)?;
        run.charge_bytes(ByteWork::Copy, widened(written.len()))?;
        if !self.finished.kept(written, room.bytes) {
            self.writes_no_more = true;
            run.content.a_script_reached(room.ends_with)?;
        }
        self.being_written.let_go_of(Ready::Every);
        self.settle(&mut run.work)
    }
}

impl FinishedScripts {
    const fn none_yet(held: HistoryCharged) -> Self {
        Self {
            pieces: VecDeque::new(),
            held,
        }
    }

    fn forget(&mut self) {
        self.pieces.clear();
        self.held.is_now(0);
    }

    fn kept(&mut self, mut written: &[u8], mut room: u64) -> bool {
        while !written.is_empty() {
            let last = self
                .pieces
                .back_mut()
                .filter(|piece| piece.len() < TEXT_PIECE_BYTES);
            let Some(last) = last else {
                let Some(left) = room.checked_sub(TEXT_PIECE_HELD_BYTES) else {
                    return false;
                };
                room = left;
                self.pieces.push_back(Vec::with_capacity(TEXT_PIECE_BYTES));
                self.held
                    .is_now(self.held.bytes().saturating_add(TEXT_PIECE_HELD_BYTES));
                continue;
            };
            let fits = TEXT_PIECE_BYTES
                .saturating_sub(last.len())
                .min(written.len());
            let (now, later) = written.split_at_checked(fits).unwrap_or((written, &[]));
            last.extend_from_slice(now);
            written = later;
        }
        true
    }

    pub(crate) fn into_pieces(self) -> Vec<Vec<u8>> {
        self.pieces.into()
    }

    pub fn moved_to(mut self, store: &dyn ByteStore) -> Result<Rc<dyn ObjectBytes>, StoreError> {
        let mut production = store.produce()?;
        while let Some(piece) = self.pieces.pop_front() {
            if let Err(refused) = production.write(&piece) {
                released_unfinished(production);
                return Err(refused);
            }
        }
        Ok(production.finished())
    }
}

fn length_of(piece: u32) -> Result<usize, RunStop> {
    usize::try_from(piece).map_err(|_| malformed())
}

fn widened(length: usize) -> u64 {
    u64::try_from(length).unwrap_or(u64::MAX)
}

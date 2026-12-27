use std::collections::BTreeMap;

use debar_image::{Arguments, PipeCall};

use super::super::done_buffers::RoomTaken;
use super::super::lent_regions::{LentBytes, LentRegion, Loan};
use super::super::stored_blocks::Block;
use super::super::work_of_a_run::ByteWork;
use super::super::{ProgramInput, Run, RunStop, malformed, stopped_by_the_store};
use super::{FAILED, MOVED_PIECE, NULL_POINTER, integer, piece_of, word_result};

const LARGEST_PIPE: u32 = 1 << 30;
const LARGEST_OFFER_OF_THE_INPUT: u32 = 8_192;
const PIPE_WORK: u64 = 2;
const LENDING_WORK: u64 = 5;
const PIPE_STATE_BYTES: u64 = 88;
const _: () = assert!(3 * (size_of::<Pipe>() + size_of::<bool>()) <= 88);
const READ_BACK_STATE_BYTES: u64 = 72;
const _: () = assert!(3 * (size_of::<PipeNumber>() + size_of::<ReadBack>()) <= 72);

#[derive(Default)]
pub struct Pipes {
    pipes: Vec<Pipe>,
    read_back: BTreeMap<PipeNumber, ReadBack>,
}

struct Pipe {
    kept: Option<KeptBytes>,
    read_to: u32,
    written_to: u32,
}

#[derive(Clone, Copy)]
struct KeptBytes {
    taken: RoomTaken,
    length: u32,
    loan: Option<Loan>,
}

#[derive(Clone, Copy)]
struct ReadBack {
    at: u32,
    length: u32,
    copy: Block,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct PipeNumber(u32);

pub fn answered(
    run: &mut Run<'_>,
    call: PipeCall,
    arguments: Arguments<'_>,
) -> Result<u64, RunStop> {
    run.charge_work(PIPE_WORK)?;
    let given = integer(run, arguments, 0)?;
    word_result(match call {
        PipeCall::MakePipe => make_a_pipe(run, given),
        PipeCall::MakePipeOverInput => make_a_pipe_over_the_input(run, given),
        PipeCall::UnreadBytes => Ok(run.pipe(given).map_or(0, |pipe| run.unread_in(pipe))),
        PipeCall::RoomToWrite => Ok(run.pipe(given).map_or(0, |pipe| run.room_in(pipe))),
        PipeCall::PointToUnread => return point_to_unread(run, arguments),
        PipeCall::PointToRoom => return point_to_room(run, arguments),
        PipeCall::BytesWereRead => {
            let bytes = integer(run, arguments, 1)?;
            let moved = run
                .pipe(given)
                .is_some_and(|pipe| run.pipe_was_read(pipe, bytes));
            Ok(if moved { 0 } else { FAILED })
        }
        PipeCall::BytesWereWritten => {
            let bytes = integer(run, arguments, 1)?;
            let moved = run
                .pipe(given)
                .is_some_and(|pipe| run.pipe_was_written(pipe, bytes));
            Ok(if moved { 0 } else { FAILED })
        }
        PipeCall::FinishPipe => finish_a_pipe(run, given),
    })
}

pub fn forget_what_was_read_back(run: &mut Run<'_>) {
    let Some(pipes) = &mut run.pipes else {
        return;
    };
    let forgotten = u64::try_from(pipes.read_back.len()).unwrap_or(u64::MAX);
    pipes.read_back.clear();
    run.memory
        .let_go(forgotten.saturating_mul(READ_BACK_STATE_BYTES));
}

fn make_a_pipe(run: &mut Run<'_>, length: u32) -> Result<u32, RunStop> {
    if length == 0 || length > LARGEST_PIPE {
        return Ok(FAILED);
    }
    run.charge_bytes(ByteWork::Fill, u64::from(length))?;
    let number = numbered_next(run)?;
    let taken = run.memory.take_room(length)?;
    run.pipes.get_or_insert_default().pipes.push(Pipe {
        kept: Some(KeptBytes {
            taken,
            length,
            loan: None,
        }),
        read_to: 0,
        written_to: 0,
    });
    Ok(number)
}

fn make_a_pipe_over_the_input(run: &mut Run<'_>, at: u32) -> Result<u32, RunStop> {
    if u64::from(at) >= run.input_length {
        return Ok(FAILED);
    }
    let number = numbered_next(run)?;
    run.pipes.get_or_insert_default().pipes.push(Pipe {
        kept: None,
        read_to: at,
        written_to: 0,
    });
    Ok(number)
}

fn numbered_next(run: &mut Run<'_>) -> Result<u32, RunStop> {
    run.memory.hold(PIPE_STATE_BYTES)?;
    let made = run.pipes.as_ref().map_or(0, |pipes| pipes.pipes.len());
    u32::try_from(made).map_err(|_| malformed())
}

fn finish_a_pipe(run: &mut Run<'_>, number: u32) -> Result<u32, RunStop> {
    let Some(pipe) = run.pipe(number).and_then(|pipe| run.held_mut(pipe)) else {
        return Ok(FAILED);
    };
    if let Some(KeptBytes { taken, loan, .. }) = pipe.kept.take() {
        run.memory.leave_to_the_next(taken, loan)?;
    }
    Ok(0)
}

fn point_to_unread(run: &mut Run<'_>, arguments: Arguments<'_>) -> Result<u64, RunStop> {
    let (number, length) = (integer(run, arguments, 0)?, integer(run, arguments, 1)?);
    let Some(number) = run.pipe(number) else {
        return Ok(NULL_POINTER);
    };
    if length == 0 || length > run.unread_in(number) {
        return Ok(NULL_POINTER);
    }
    let at = run.held(number)?.read_to;
    if run.held(number)?.kept.is_some() {
        return lend_from_a_pipe(run, number, at, length);
    }
    run.charge_work(LENDING_WORK)?;
    let bytes = match run.input {
        ProgramInput::TheObject => LentBytes::OfTheObject { at },
        ProgramInput::WhatItWrote => {
            LentBytes::SharedUntilWritten(read_back_from(run, number, at, length)?)
        }
    };
    lend(run, bytes, length)
}

fn point_to_room(run: &mut Run<'_>, arguments: Arguments<'_>) -> Result<u64, RunStop> {
    let (number, length) = (integer(run, arguments, 0)?, integer(run, arguments, 1)?);
    let Some(number) = run.pipe(number) else {
        return Ok(NULL_POINTER);
    };
    if length == 0 || length > run.room_in(number) {
        return Ok(NULL_POINTER);
    }
    let at = run.held(number)?.written_to;
    lend_from_a_pipe(run, number, at, length)
}

fn lend(run: &mut Run<'_>, bytes: LentBytes, length: u32) -> Result<u64, RunStop> {
    run.memory
        .lend(LentRegion { bytes, length })
        .map(|pointer| pointer.0)
}

fn lend_from_a_pipe(
    run: &mut Run<'_>,
    number: PipeNumber,
    at: u32,
    length: u32,
) -> Result<u64, RunStop> {
    run.charge_work(LENDING_WORK)?;
    let KeptBytes { taken, loan, .. } = run.held(number)?.kept.ok_or_else(malformed)?;
    let loan = match loan {
        Some(loan) => loan,
        None => run.memory.new_loan()?,
    };
    if let Some(kept) = run.held_mut(number).and_then(|pipe| pipe.kept.as_mut()) {
        kept.loan = Some(loan);
    }
    let bytes = LentBytes::Block {
        block: Block {
            buffer: taken.buffer,
            at,
        },
        loan: Some(loan),
    };
    lend(run, bytes, length)
}

fn read_back_from(
    run: &mut Run<'_>,
    number: PipeNumber,
    at: u32,
    length: u32,
) -> Result<Block, RunStop> {
    let held = run
        .pipes
        .as_ref()
        .and_then(|pipes| pipes.read_back.get(&number))
        .copied();
    if let Some(ReadBack {
        at: copied_from,
        length: copied,
        copy,
    }) = held
        && let Some(within) = at.checked_sub(copied_from)
        && within.saturating_add(length) <= copied
    {
        return copy.moved(u64::from(within));
    }
    let offered = run.unread_in(number);
    let copy = Block {
        buffer: run.memory.take_store_buffer(offered)?,
        at: 0,
    };
    let mut piece = std::mem::take(&mut run.piece);
    let copied = run.copied_from_the_input(number, offered, copy, &mut piece);
    run.piece = piece;
    copied?;
    if held.is_none() {
        run.memory.hold(READ_BACK_STATE_BYTES)?;
    }
    run.pipes.get_or_insert_default().read_back.insert(
        number,
        ReadBack {
            at,
            length: offered,
            copy,
        },
    );
    Ok(copy)
}

impl Run<'_> {
    pub fn pipe(&self, number: u32) -> Option<PipeNumber> {
        let made = self.pipes.as_ref()?.pipes.len();
        usize::try_from(number)
            .is_ok_and(|number| number < made)
            .then_some(PipeNumber(number))
    }

    pub fn unread_in(&self, pipe: PipeNumber) -> u32 {
        let Ok(pipe) = self.held(pipe) else {
            return 0;
        };
        if pipe.kept.is_some() {
            return pipe.written_to.saturating_sub(pipe.read_to);
        }
        let unread = self.input_length.saturating_sub(u64::from(pipe.read_to));
        u32::try_from(unread)
            .unwrap_or(LARGEST_OFFER_OF_THE_INPUT)
            .min(LARGEST_OFFER_OF_THE_INPUT)
    }

    pub fn room_in(&self, pipe: PipeNumber) -> u32 {
        self.held(pipe).map_or(0, |pipe| {
            pipe.kept
                .map_or(0, |kept| kept.length.saturating_sub(pipe.written_to))
        })
    }

    pub fn read_from_pipe(
        &mut self,
        pipe: PipeNumber,
        past: u32,
        into: &mut [u8],
    ) -> Result<(), RunStop> {
        let length = within_what_is_there(past, into.len(), self.unread_in(pipe))?;
        self.charge_work(PIPE_WORK)?;
        let Pipe { kept, read_to, .. } = self.held(pipe)?;
        let at = read_to.checked_add(past).ok_or_else(malformed)?;
        if let Some(KeptBytes { taken, .. }) = *kept {
            self.charge_bytes(ByteWork::Copy, length)?;
            return self
                .memory
                .store()
                .read(taken.buffer, at, into)
                .map_err(stopped_by_the_store);
        }
        self.charge_bytes(ByteWork::ObjectRead, length)?;
        Ok(self.read_input(u64::from(at), into)?)
    }

    #[expect(dead_code, reason = "the decoders that write to pipes come next")]
    pub fn write_to_pipe(
        &mut self,
        pipe: PipeNumber,
        past: u32,
        bytes: &[u8],
    ) -> Result<(), RunStop> {
        let length = within_what_is_there(past, bytes.len(), self.room_in(pipe))?;
        self.charge_work(PIPE_WORK)?;
        self.charge_bytes(ByteWork::Copy, length)?;
        let Pipe {
            kept, written_to, ..
        } = self.held(pipe)?;
        let at = written_to.checked_add(past).ok_or_else(malformed)?;
        let KeptBytes { taken, .. } = kept.ok_or_else(malformed)?;
        self.memory
            .store()
            .write(taken.buffer, at, bytes)
            .map_err(stopped_by_the_store)
    }

    pub fn pipe_was_read(&mut self, pipe: PipeNumber, bytes: u32) -> bool {
        let Some(pipe) = self.held_mut(pipe) else {
            return false;
        };
        let after = pipe.read_to.wrapping_add(bytes);
        let Some(KeptBytes { length, .. }) = pipe.kept else {
            pipe.read_to = after;
            return true;
        };
        if pipe.written_to <= pipe.read_to {
            return false;
        }
        pipe.read_to = after.min(pipe.written_to);
        if pipe.read_to >= length && pipe.written_to >= length {
            (pipe.read_to, pipe.written_to) = (0, 0);
        }
        true
    }

    pub fn pipe_was_written(&mut self, pipe: PipeNumber, bytes: u32) -> bool {
        let Some(pipe) = self.held_mut(pipe) else {
            return false;
        };
        let Some(KeptBytes { length, .. }) = pipe.kept else {
            return false;
        };
        pipe.written_to = pipe.written_to.wrapping_add(bytes).min(length);
        true
    }

    fn held(&self, PipeNumber(number): PipeNumber) -> Result<&Pipe, RunStop> {
        self.pipes
            .as_ref()
            .and_then(|pipes| pipes.pipes.get(usize::try_from(number).ok()?))
            .ok_or_else(malformed)
    }

    fn held_mut(&mut self, PipeNumber(number): PipeNumber) -> Option<&mut Pipe> {
        self.pipes
            .as_mut()?
            .pipes
            .get_mut(usize::try_from(number).ok()?)
    }

    fn copied_from_the_input(
        &mut self,
        pipe: PipeNumber,
        length: u32,
        into: Block,
        piece: &mut Vec<u8>,
    ) -> Result<(), RunStop> {
        let mut copied = 0u32;
        while copied < length {
            let taken = length.saturating_sub(copied).min(MOVED_PIECE);
            let piece = piece_of(piece, taken)?;
            self.read_from_pipe(pipe, copied, piece)?;
            self.charge_work(PIPE_WORK)?;
            self.charge_bytes(ByteWork::TableWrite, u64::from(taken))?;
            into.moved(u64::from(copied))?.write(self, piece)?;
            copied = copied.saturating_add(taken);
        }
        Ok(())
    }
}

fn within_what_is_there(past: u32, length: usize, there: u32) -> Result<u64, RunStop> {
    let length = u32::try_from(length).map_err(|_| malformed())?;
    past.checked_add(length)
        .filter(|end| *end <= there)
        .map(|_| u64::from(length))
        .ok_or_else(malformed)
}

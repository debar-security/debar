use debar_image::{Arguments, StreamCall};
use debar_matching::WorkMeter;
use debar_platform::input::InputError;

use super::super::done_buffers::RoomTaken;
use super::super::{ProgramLimit, Run, RunStop, malformed};
use super::pipes::PipeNumber;
use super::{FAILED, MOVED_PIECE, integer, piece_of, word_result};
use crate::decoder_history::DecoderMemory;
use crate::fed_by_pieces::{Answered, FedByPieces, NotDecoded, Went};
use crate::limits::Limit;
use crate::lzma_decoder::{LzmaAnswer, LzmaInPasses, LzmaProperties};

const STREAM_WORK: u64 = 2;
const STREAM_OPENED_WORK: u64 = 20;
const STREAM_FED_WORK: u64 = 20;
const SCAN_TIME_FOR_A_UNIT_OF_DECODING: u64 = 2;
const STREAM_STATE_BYTES: u64 = 48;
const _: () = assert!(3 * size_of::<Slot<LzmaInPasses>>() <= 48);
const LZMA_HEADER_BYTES: usize = 13;
const LARGEST_LZMA_DICTIONARY: u32 = 1 << 30;
const SIZE_NOT_TOLD: u64 = u64::MAX;
const LZMA_DAMAGED: u32 = 1;

#[derive(Default)]
pub struct Streams {
    lzma: Vec<Slot<LzmaInPasses>>,
    output: Vec<u8>,
}

enum Slot<D> {
    Open(Box<Stream<D>>),
    Refused(PipesOfAStream),
    Closed,
}

struct Stream<D> {
    pipes: PipesOfAStream,
    decoder: D,
    rooms: Vec<RoomTaken>,
}

#[derive(Clone, Copy)]
struct PipesOfAStream {
    from: PipeNumber,
    to: PipeNumber,
}

type ListOf<D> = fn(&mut Streams) -> &mut Vec<Slot<D>>;

struct Kind<D: FedByPieces> {
    list: ListOf<D>,
    answer: fn(D::Answer) -> Given,
    refused: Given,
    closed_after_a_refusal: u32,
}

struct Given {
    answer: u32,
    closes: bool,
}

const LZMA: Kind<LzmaInPasses> = Kind {
    list: |streams| &mut streams.lzma,
    answer: |answer| match answer {
        LzmaAnswer::GoesOn => Given {
            answer: 0,
            closes: false,
        },
        LzmaAnswer::IsDamaged => Given {
            answer: LZMA_DAMAGED,
            closes: true,
        },
        LzmaAnswer::Ended => Given {
            answer: 2,
            closes: false,
        },
    },
    refused: Given {
        answer: LZMA_DAMAGED,
        closes: true,
    },
    closed_after_a_refusal: 0,
};

pub fn answered(
    run: &mut Run<'_>,
    call: StreamCall,
    arguments: Arguments<'_>,
) -> Result<u64, RunStop> {
    run.charge_work(STREAM_WORK)?;
    word_result(match call {
        StreamCall::OpenLzma => open_lzma(run, arguments),
        StreamCall::DecodeLzma => decode(run, &LZMA, arguments),
        StreamCall::CloseLzma => close(run, &LZMA, arguments),
    })
}

fn open_lzma(run: &mut Run<'_>, arguments: Arguments<'_>) -> Result<u32, RunStop> {
    let Some(pipes) = pipes_of_a_stream(run, arguments)? else {
        return Ok(FAILED);
    };
    let mut header = [0u8; LZMA_HEADER_BYTES];
    let taken = u32::try_from(header.len()).map_err(|_| malformed())?;
    if run.unread_in(pipes.from) < taken {
        return Ok(FAILED);
    }
    run.read_from_pipe(pipes.from, 0, &mut header)?;
    run.pipe_was_read(pipes.from, taken);
    let (properties, size) = read_lzma_header(header);
    let Some(properties) = properties else {
        add(run, &LZMA, Slot::Refused(pipes))?;
        return Ok(LZMA_DAMAGED);
    };
    let first = LzmaInPasses::bytes_held_at_first(properties);
    let size = (size != SIZE_NOT_TOLD).then_some(size);
    open(run, &LZMA, pipes, first, |memory, work| {
        LzmaInPasses::new(properties, size, memory, work)
    })
}

fn read_lzma_header(header: [u8; LZMA_HEADER_BYTES]) -> (Option<LzmaProperties>, u64) {
    let [first, d0, d1, d2, d3, s0, s1, s2, s3, s4, s5, s6, s7] = header;
    let dictionary = u32::from_le_bytes([d0, d1, d2, d3]);
    let properties = LzmaProperties::read(first, dictionary)
        .filter(|properties| properties.dictionary <= LARGEST_LZMA_DICTIONARY);
    let size = u64::from_le_bytes([s0, s1, s2, s3, s4, s5, s6, s7]);
    (properties, size)
}

fn pipes_of_a_stream(
    run: &mut Run<'_>,
    arguments: Arguments<'_>,
) -> Result<Option<PipesOfAStream>, RunStop> {
    let (from, to) = (integer(run, arguments, 0)?, integer(run, arguments, 1)?);
    Ok(run
        .pipe(from)
        .zip(run.pipe(to))
        .map(|(from, to)| PipesOfAStream { from, to }))
}

fn open<D: FedByPieces>(
    run: &mut Run<'_>,
    kind: &Kind<D>,
    pipes: PipesOfAStream,
    bytes_held_at_first: u64,
    decoder: impl FnOnce(DecoderMemory, &WorkMeter) -> Result<D, NotDecoded>,
) -> Result<u32, RunStop> {
    run.charge_work(STREAM_OPENED_WORK)?;
    let mut rooms = Vec::new();
    take_room(run, &mut rooms, bytes_held_at_first)?;
    let mut work = DecodingCharged::for_what_is_left_of(run);
    let decoder = decoder(run.decoder_memory.clone(), &work.meter).map_err(stopped)?;
    work.charge(run)?;
    let stream = Box::new(Stream {
        pipes,
        decoder,
        rooms,
    });
    add(run, kind, Slot::Open(stream))
}

fn add<D: FedByPieces>(run: &mut Run<'_>, kind: &Kind<D>, slot: Slot<D>) -> Result<u32, RunStop> {
    run.memory.hold(STREAM_STATE_BYTES)?;
    let list = (kind.list)(run.streams.get_or_insert_default());
    let number = u32::try_from(list.len()).map_err(|_| malformed())?;
    list.push(slot);
    Ok(number)
}

fn taken_up<D: FedByPieces>(run: &mut Run<'_>, kind: &Kind<D>, number: u32) -> Slot<D> {
    slot(run, kind, number).map_or(Slot::Closed, |slot| std::mem::replace(slot, Slot::Closed))
}

fn slot<'s, D: FedByPieces>(
    run: &'s mut Run<'_>,
    kind: &Kind<D>,
    number: u32,
) -> Option<&'s mut Slot<D>> {
    (kind.list)(run.streams.as_mut()?).get_mut(usize::try_from(number).ok()?)
}

fn put_back<D: FedByPieces>(run: &mut Run<'_>, kind: &Kind<D>, number: u32, open: Slot<D>) {
    if let Some(slot) = slot(run, kind, number) {
        *slot = open;
    }
}

fn close<D: FedByPieces>(
    run: &mut Run<'_>,
    kind: &Kind<D>,
    arguments: Arguments<'_>,
) -> Result<u32, RunStop> {
    let number = integer(run, arguments, 0)?;
    match taken_up(run, kind, number) {
        Slot::Open(stream) => {
            leave_its_room(run, stream.rooms)?;
            Ok(0)
        }
        Slot::Refused(_) => Ok(kind.closed_after_a_refusal),
        Slot::Closed => Ok(FAILED),
    }
}

fn decode<D: FedByPieces>(
    run: &mut Run<'_>,
    kind: &Kind<D>,
    arguments: Arguments<'_>,
) -> Result<u32, RunStop> {
    let number = integer(run, arguments, 0)?;
    let taken_up = taken_up(run, kind, number);
    let pipes = match &taken_up {
        Slot::Open(stream) => stream.pipes,
        Slot::Refused(pipes) => *pipes,
        Slot::Closed => return Ok(FAILED),
    };
    let (unread, room) = (run.unread_in(pipes.from), run.room_in(pipes.to));
    if unread == 0 || room == 0 {
        put_back(run, kind, number, taken_up);
        return Ok(FAILED);
    }
    let Slot::Open(mut stream) = taken_up else {
        if !kind.refused.closes {
            put_back(run, kind, number, taken_up);
        }
        return Ok(kind.refused.answer);
    };
    let went = fed(run, &mut stream, unread, room)?;
    run.pipe_was_read(pipes.from, went.used);
    run.pipe_was_written(pipes.to, went.made);
    let Given { answer, closes } = (kind.answer)(went.answer);
    if closes {
        leave_its_room(run, stream.rooms)?;
    } else {
        put_back(run, kind, number, Slot::Open(stream));
    }
    Ok(answer)
}

fn fed<D: FedByPieces>(
    run: &mut Run<'_>,
    stream: &mut Stream<D>,
    unread: u32,
    room: u32,
) -> Result<Answered<D::Answer>, RunStop> {
    run.charge_work(STREAM_FED_WORK)?;
    let mut piece = std::mem::take(&mut run.piece);
    let mut output = std::mem::take(&mut run.streams.get_or_insert_default().output);
    let went = fed_by_pieces(run, stream, (unread, room), &mut piece, &mut output);
    run.piece = piece;
    output.clear();
    run.streams.get_or_insert_default().output = output;
    went
}

fn fed_by_pieces<D: FedByPieces>(
    run: &mut Run<'_>,
    stream: &mut Stream<D>,
    (unread, room): (u32, u32),
    piece: &mut Vec<u8>,
    output: &mut Vec<u8>,
) -> Result<Answered<D::Answer>, RunStop> {
    let PipesOfAStream { from, to } = stream.pipes;
    let mut work = DecodingCharged::for_what_is_left_of(run);
    stream.decoder.begin_a_call(room, &work.meter);
    let mut given = 0u32;
    let mut made = 0u32;
    let mut wants_input = true;
    loop {
        if wants_input {
            let length = unread.saturating_sub(given).min(MOVED_PIECE);
            let piece = piece_of(piece, length)?;
            run.read_from_pipe(from, given, piece)?;
            stream.decoder.take_in(piece);
            given = given.saturating_add(length);
        }
        let more = stream.decoder.bytes_to_grow_by();
        if more > 0 {
            take_room(run, &mut stream.rooms, more)?;
            stream.decoder.grow().map_err(stopped)?;
        }
        output.clear();
        let went = stream
            .decoder
            .go_on(unread.saturating_sub(given), output)
            .map_err(stopped)?;
        work.charge(run)?;
        if !output.is_empty() {
            run.write_to_pipe(to, made, output)?;
            let length = u32::try_from(output.len()).map_err(|_| malformed())?;
            made = made.saturating_add(length);
        }
        match went {
            Went::WantsInput => wants_input = true,
            Went::HandsOver => wants_input = false,
            Went::Answers(answered) => return Ok(answered),
        }
    }
}

fn take_room(run: &mut Run<'_>, rooms: &mut Vec<RoomTaken>, bytes: u64) -> Result<(), RunStop> {
    let bytes = u32::try_from(bytes).map_err(|_| out_of_decoder_memory())?;
    rooms.push(run.memory.take_room_written_to_by_no_one(bytes)?);
    Ok(())
}

fn leave_its_room(run: &mut Run<'_>, rooms: Vec<RoomTaken>) -> Result<(), RunStop> {
    rooms
        .into_iter()
        .try_for_each(|taken| run.memory.leave_to_the_next(taken, None))
}

const fn out_of_decoder_memory() -> RunStop {
    RunStop::Limit(ProgramLimit::Buffers(Limit::LargestDecoderHistory))
}

fn stopped(why: NotDecoded) -> RunStop {
    match why {
        NotDecoded::Input(InputError::WorkSpent) => RunStop::Limit(ProgramLimit::Work),
        NotDecoded::Input(error) => RunStop::from(error),
        NotDecoded::OutOfMemory => out_of_decoder_memory(),
    }
}

struct DecodingCharged {
    meter: WorkMeter,
    charged: u64,
}

impl DecodingCharged {
    fn for_what_is_left_of(run: &Run<'_>) -> Self {
        let left = run.work.left();
        Self {
            meter: WorkMeter::allowing(left.saturating_mul(SCAN_TIME_FOR_A_UNIT_OF_DECODING)),
            charged: 0,
        }
    }

    fn charge(&mut self, run: &mut Run<'_>) -> Result<(), RunStop> {
        let done = self
            .meter
            .spent()
            .div_ceil(SCAN_TIME_FOR_A_UNIT_OF_DECODING);
        let more = done.saturating_sub(self.charged);
        self.charged = done;
        run.charge_work(more)
    }
}

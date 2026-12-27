use debar_platform::input::InputError;

use super::{Suspect, lies_in};
use crate::little_endian::{Fields, read_within};

const BODY_BYTES: u32 = 0x0fd2;
const DECRYPTOR_BYTES: u64 = 200;
const OPCODES_START_BEFORE: usize = 194;
const STATE_SAVED_AT: usize = 1;
const STATE_SAVED: [u8; 2] = [0x9c, 0x60];
const DECRYPTOR_FOLLOWS_AT: usize = 3;
const FARTHEST_CALL: u32 = 0xff;
const STACK_REGISTER: u8 = 4;
const ARITHMETIC_ON_A_REGISTER: u8 = 0x81;
const CALL: u8 = 0xe8;
const DATA_SEGMENT: u8 = 0x3e;
const XOR_A_BYTE: u8 = 0x80;
const JUMP_IF_NOT_ZERO: u8 = 0x75;
const MOVE: u8 = 0xb8;
const POP: u8 = 0x58;
const DECREMENT: u8 = 0x48;
const XOR_BEHIND_A_POINTER: u8 = 0xb0;

pub fn marks(suspect: &Suspect<'_, '_>) -> Result<bool, InputError> {
    let entered_at = suspect.executable.entry_point;
    if !lies_in(suspect.last, entered_at, BODY_BYTES) {
        return Ok(false);
    }
    let entered = read_within(suspect.object, u64::from(entered_at), DECRYPTOR_BYTES)?;
    Ok(entered.is_some_and(|code| {
        code.get(STATE_SAVED_AT..DECRYPTOR_FOLLOWS_AT) == Some(&STATE_SAVED)
            && Decryptor::entered(&code).loops_over_the_body().is_some()
    }))
}

struct Decryptor<'c> {
    code: &'c [u8],
    at: usize,
    pointer: Option<u8>,
    counter: Option<u8>,
}

impl<'c> Decryptor<'c> {
    const fn entered(code: &'c [u8]) -> Self {
        Self {
            code,
            at: DECRYPTOR_FOLLOWS_AT,
            pointer: None,
            counter: None,
        }
    }

    fn loops_over_the_body(mut self) -> Option<()> {
        self.skip_filler();
        let over = self.operand();
        self.take(CALL)?;
        self.skip(4);
        self.skip(
            usize::try_from(over)
                .ok()
                .filter(|_| over < FARTHEST_CALL)?,
        );

        let pointer = register_of(self.opcode()?, POP).filter(|it| *it != STACK_REGISTER)?;
        self.skip(1);
        self.pointer = Some(pointer);

        self.skip_filler_until_the_counter_is_set()?;
        let loop_starts_at = self.at;
        self.skip_filler();
        if self.opcode()? == DATA_SEGMENT {
            self.skip(1);
        }
        let xor_at = self.at;
        self.take(XOR_A_BYTE)?;
        self.take_operand_byte(XOR_BEHIND_A_POINTER.checked_add(pointer)?)?;
        self.skip(5);
        self.skip_filler();
        self.take(DECREMENT.checked_add(pointer)?)?;
        self.skip_filler();
        self.take(DECREMENT.checked_add(self.counter?)?)?;
        self.take_operand_byte(JUMP_IF_NOT_ZERO)?;

        let back = self.code.get(self.at).copied()?.cast_signed();
        let target = self
            .at
            .checked_add(1)?
            .checked_add_signed(isize::from(back))?;
        (loop_starts_at..=xor_at.saturating_add(3))
            .contains(&target)
            .then_some(())
    }

    fn skip_filler(&mut self) {
        while self.skip_one_filler().is_some() {}
    }

    fn skip_filler_until_the_counter_is_set(&mut self) -> Option<()> {
        loop {
            let set = register_of(self.opcode()?, MOVE).filter(|it| *it != STACK_REGISTER);
            if let Some(counter) = set
                && self.operand() == BODY_BYTES
            {
                self.counter = Some(counter);
                self.skip(5);
                return Some(());
            }
            self.skip_one_filler()?;
        }
    }

    fn skip_one_filler(&mut self) -> Option<()> {
        let opcode = self.opcode()?;
        let length = if opcode == ARITHMETIC_ON_A_REGISTER {
            6
        } else {
            let (register, length) = register_of(opcode, MOVE)
                .map(|register| (register, 5))
                .or_else(|| Some((register_of(opcode, DECREMENT)?, 1)))?;
            let is_free = register != STACK_REGISTER
                && Some(register) != self.pointer
                && Some(register) != self.counter;
            is_free.then_some(length)?
        };
        self.skip(length);
        Some(())
    }

    fn opcode(&self) -> Option<u8> {
        if self.at >= OPCODES_START_BEFORE {
            return None;
        }
        self.code.get(self.at).copied()
    }

    fn operand(&self) -> u32 {
        Fields::of(self.code).u32_at(self.at.saturating_add(1))
    }

    fn take(&mut self, opcode: u8) -> Option<()> {
        (self.opcode()? == opcode).then(|| self.skip(1))
    }

    fn take_operand_byte(&mut self, byte: u8) -> Option<()> {
        (*self.code.get(self.at)? == byte).then(|| self.skip(1))
    }

    const fn skip(&mut self, bytes: usize) {
        self.at = self.at.saturating_add(bytes);
    }
}

fn register_of(opcode: u8, instruction: u8) -> Option<u8> {
    opcode
        .checked_sub(instruction)
        .filter(|register| *register < 8)
}

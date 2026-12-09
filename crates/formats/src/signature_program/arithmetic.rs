use debar_image::{Arithmetic, Comparison, DivisionOverflow, Shift, Width};

use super::{ProgramFault, RunStop};

fn low<const N: usize>(value: u64) -> [u8; N] {
    let mut bytes = [0u8; N];
    for (to, from) in bytes.iter_mut().zip(value.to_le_bytes()) {
        *to = from;
    }
    bytes
}

pub fn signed_word(value: u64) -> i32 {
    i32::from_le_bytes(low(value))
}

fn signed(value: u64, width: Width) -> i64 {
    match width {
        Width::Bit => i64::from(u8::from(value & 1 == 1)),
        Width::Byte => i64::from(i8::from_le_bytes(low(value))),
        Width::Half => i64::from(i16::from_le_bytes(low(value))),
        Width::Word => i64::from(signed_word(value)),
        Width::Double => i64::from_le_bytes(low(value)),
    }
}

fn unsigned(value: u64, width: Width) -> u64 {
    match width {
        Width::Bit => value & 1,
        Width::Byte => u64::from(u8::from_le_bytes(low(value))),
        Width::Half => u64::from(u16::from_le_bytes(low(value))),
        Width::Word => u64::from(u32::from_le_bytes(low(value))),
        Width::Double => value,
    }
}

fn least_signed(width: Width) -> i64 {
    match width {
        Width::Bit => 0,
        Width::Byte => i64::from(i8::MIN),
        Width::Half => i64::from(i16::MIN),
        Width::Word => i64::from(i32::MIN),
        Width::Double => i64::MIN,
    }
}

fn divided(
    width: Width,
    left: u64,
    right: u64,
    overflow: DivisionOverflow,
    remainder: bool,
) -> Result<u64, RunStop> {
    let (left, right) = (signed(left, width), signed(right, width));
    if right == 0 {
        return Err(RunStop::Fault(ProgramFault::DivisionByZero));
    }
    if left == least_signed(width) && right == -1 && overflow == DivisionOverflow::Faults {
        return Err(RunStop::Fault(ProgramFault::DivisionOverflow));
    }
    let result = if remainder {
        left.checked_rem(right).unwrap_or(0)
    } else {
        left.checked_div(right).unwrap_or(left)
    };
    Ok(result.cast_unsigned())
}

pub fn arithmetic(
    operation: Arithmetic,
    width: Width,
    left: u64,
    right: u64,
) -> Result<u64, RunStop> {
    let (a, b) = (unsigned(left, width), unsigned(right, width));
    Ok(match operation {
        Arithmetic::Add => a.wrapping_add(b),
        Arithmetic::Subtract => a.wrapping_sub(b),
        Arithmetic::Multiply => a.wrapping_mul(b),
        Arithmetic::And => a & b,
        Arithmetic::Or => a | b,
        Arithmetic::Xor => a ^ b,
        Arithmetic::UnsignedDivide => a
            .checked_div(b)
            .ok_or(RunStop::Fault(ProgramFault::DivisionByZero))?,
        Arithmetic::UnsignedRemainder => a
            .checked_rem(b)
            .ok_or(RunStop::Fault(ProgramFault::DivisionByZero))?,
        Arithmetic::SignedDivide(overflow) => divided(width, left, right, overflow, false)?,
        Arithmetic::SignedRemainder(overflow) => divided(width, left, right, overflow, true)?,
    })
}

pub fn shift(
    shift: Shift,
    width: Width,
    widest_amount: u8,
    value: u64,
    amount: u64,
) -> Result<u64, RunStop> {
    let amount = unsigned(amount, width);
    if amount > u64::from(widest_amount) {
        return Err(RunStop::Fault(ProgramFault::ShiftTooFar));
    }
    let amount = u32::try_from(amount).unwrap_or(u32::MAX);
    let value_bits = unsigned(value, width);
    Ok(if width == Width::Double {
        match shift {
            Shift::Left => value_bits.wrapping_shl(amount),
            Shift::RightLogical => value_bits.wrapping_shr(amount),
            Shift::RightArithmetic => signed(value, width).wrapping_shr(amount).cast_unsigned(),
        }
    } else {
        let promoted = u32::try_from(value_bits).unwrap_or(0);
        let promoted_signed = i32::try_from(signed(value, width)).unwrap_or(0);
        let result = match shift {
            Shift::Left => promoted.wrapping_shl(amount),
            Shift::RightLogical => promoted.wrapping_shr(amount),
            Shift::RightArithmetic => promoted_signed.wrapping_shr(amount).cast_unsigned(),
        };
        u64::from(result)
    })
}

pub fn compare(comparison: Comparison, width: Width, left: u64, right: u64) -> bool {
    let (a, b) = (unsigned(left, width), unsigned(right, width));
    let (x, y) = (signed(left, width), signed(right, width));
    match comparison {
        Comparison::Equal => a == b,
        Comparison::NotEqual => a != b,
        Comparison::UnsignedGreater => a > b,
        Comparison::UnsignedGreaterOrEqual => a >= b,
        Comparison::UnsignedLess => a < b,
        Comparison::UnsignedLessOrEqual => a <= b,
        Comparison::SignedGreater => x > y,
        Comparison::SignedGreaterOrEqual => x >= y,
        Comparison::SignedLess => x < y,
        Comparison::SignedLessOrEqual => x <= y,
    }
}

pub fn sign_extended(value: u64, sign_bit: u8) -> u64 {
    if sign_bit == 0 || sign_bit >= 64 {
        return value;
    }
    let unused = 64u32.saturating_sub(u32::from(sign_bit));
    (value
        .wrapping_shl(unused)
        .cast_signed()
        .wrapping_shr(unused))
    .cast_unsigned()
}

pub fn byte_swapped(value: u64, width: Width) -> u64 {
    match width {
        Width::Bit | Width::Byte => value,
        Width::Half => u64::from(u16::from_le_bytes(low(value)).swap_bytes()),
        Width::Word => u64::from(u32::from_le_bytes(low(value)).swap_bytes()),
        Width::Double => value.swap_bytes(),
    }
}

pub fn run_result(value: u64, width: Width) -> u32 {
    u32::try_from(unsigned(value, width) & u64::from(u32::MAX)).unwrap_or(0)
}

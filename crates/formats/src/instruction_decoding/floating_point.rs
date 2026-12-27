use debar_image::X86Operation as Op;

use crate::instruction_decoding::{OperandSize, OperandSize as Size};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StackOperands {
    None,
    Chosen,
    TopThenChosen,
    ChosenThenTop,
}

const ARITHMETIC: [Op; 8] = [
    Op::Fadd,
    Op::Fmul,
    Op::Fcom,
    Op::Fcomp,
    Op::Fsub,
    Op::Fsubr,
    Op::Fdiv,
    Op::Fdivr,
];
const INTEGER_ARITHMETIC: [Op; 8] = [
    Op::Fiadd,
    Op::Fimul,
    Op::Ficom,
    Op::Ficomp,
    Op::Fisub,
    Op::Fisubr,
    Op::Fidiv,
    Op::Fidivr,
];

pub fn on_memory(row: u8, middle: u8) -> Option<(Op, OperandSize)> {
    let of = |operations: &[Op; 8], size| Some((*operations.get(usize::from(middle))?, size));
    match row {
        0 => of(&ARITHMETIC, Size::Double),
        1 => match middle {
            0 => Some((Op::Fld, Size::Double)),
            2 => Some((Op::Fst, Size::Double)),
            3 => Some((Op::Fstp, Size::Double)),
            4 => Some((Op::Fldenv, Size::State)),
            5 => Some((Op::Fldcw, Size::Word)),
            6 => Some((Op::Fstenv, Size::State)),
            7 => Some((Op::Fstcw, Size::Word)),
            _ => None,
        },
        2 => of(&INTEGER_ARITHMETIC, Size::Double),
        3 => match middle {
            0 => Some((Op::Fild, Size::Double)),
            1 => Some((Op::Fisttp, Size::Double)),
            2 => Some((Op::Fist, Size::Double)),
            3 => Some((Op::Fistp, Size::Double)),
            5 => Some((Op::Fld, Size::Ten)),
            7 => Some((Op::Fstp, Size::Ten)),
            _ => None,
        },
        4 => of(&ARITHMETIC, Size::Quad),
        5 => match middle {
            0 => Some((Op::Fld, Size::Quad)),
            1 => Some((Op::Fisttp, Size::Quad)),
            2 => Some((Op::Fst, Size::Quad)),
            3 => Some((Op::Fstp, Size::Quad)),
            4 => Some((Op::Frstor, Size::State)),
            6 => Some((Op::Fsave, Size::State)),
            7 => Some((Op::Fstsw, Size::Word)),
            _ => None,
        },
        6 => of(&INTEGER_ARITHMETIC, Size::Word),
        7 => match middle {
            0 => Some((Op::Fild, Size::Word)),
            1 => Some((Op::Fisttp, Size::Word)),
            2 => Some((Op::Fist, Size::Word)),
            3 => Some((Op::Fistp, Size::Word)),
            4 => Some((Op::Fbld, Size::Ten)),
            5 => Some((Op::Fild, Size::Quad)),
            6 => Some((Op::Fbstp, Size::Ten)),
            7 => Some((Op::Fistp, Size::Quad)),
            _ => None,
        },
        _ => None,
    }
}

pub fn on_the_stack(row: u8, middle: u8, place: u8) -> Option<(Op, StackOperands)> {
    use StackOperands::{Chosen, ChosenThenTop, None as Alone, TopThenChosen};
    let described = match (row, middle, place) {
        (0, _, _) => (*ARITHMETIC.get(usize::from(middle))?, TopThenChosen),
        (1, 0, _) => (Op::Fld, TopThenChosen),
        (1, 1, _) => (Op::Fxch, TopThenChosen),
        (1, 2, 0) => (Op::Fnop, Alone),
        (1, 5, 6) => (Op::Fldz, TopThenChosen),
        (1, 4..=7, _) => (without_operands(middle, place)?, Alone),
        (2, 0, _) => (Op::Fcmovb, TopThenChosen),
        (2, 1, _) => (Op::Fcmove, TopThenChosen),
        (2, 2, _) => (Op::Fcmovbe, TopThenChosen),
        (2, 3, _) => (Op::Fcmovu, TopThenChosen),
        (2, 5, 1) => (Op::Fucompp, Alone),
        (3, 0, _) => (Op::Fcmovnb, TopThenChosen),
        (3, 1, _) => (Op::Fcmovne, TopThenChosen),
        (3, 2, _) => (Op::Fcmovnbe, TopThenChosen),
        (3, 3, _) => (Op::Fcmovnu, TopThenChosen),
        (3, 4, 2) => (Op::Fclex, Alone),
        (3, 4, 3) => (Op::Finit, Alone),
        (3, 5, _) => (Op::Fucomi, TopThenChosen),
        (3, 6, _) => (Op::Fcomi, TopThenChosen),
        (4, 0, _) => (Op::Fadd, ChosenThenTop),
        (4, 1, _) => (Op::Fmul, ChosenThenTop),
        (4, 4, _) => (Op::Fsubr, ChosenThenTop),
        (4, 5, _) => (Op::Fsub, ChosenThenTop),
        (4, 6, _) => (Op::Fdivr, ChosenThenTop),
        (4, 7, _) => (Op::Fdiv, ChosenThenTop),
        (5, 0, _) => (Op::Ffree, Chosen),
        (5, 2, _) => (Op::Fst, Chosen),
        (5, 3, _) => (Op::Fstp, Chosen),
        (5, 4, _) => (Op::Fucom, ChosenThenTop),
        (5, 5, _) => (Op::Fucomp, ChosenThenTop),
        (6, 0, _) => (Op::Faddp, ChosenThenTop),
        (6, 1, _) => (Op::Fmulp, ChosenThenTop),
        (6, 3, 1) => (Op::Fcompp, Alone),
        (6, 4, _) => (Op::Fsubrp, ChosenThenTop),
        (6, 5, _) => (Op::Fsubp, ChosenThenTop),
        (6, 6, _) => (Op::Fdivrp, ChosenThenTop),
        (6, 7, _) => (Op::Fdivp, ChosenThenTop),
        (7, 4, 1) => (Op::Fstsw, Alone),
        (7, 5, _) => (Op::Fucomip, TopThenChosen),
        (7, 6, _) => (Op::Fcomip, TopThenChosen),
        _ => return None,
    };
    Some(described)
}

const fn without_operands(middle: u8, place: u8) -> Option<Op> {
    Some(match (middle, place) {
        (4, 0) => Op::Fchs,
        (4, 1) => Op::Fabs,
        (4, 4) => Op::Ftst,
        (4, 5) => Op::Fxam,
        (5, 0) => Op::Fld1,
        (5, 1) => Op::Fldl2t,
        (5, 2) => Op::Fldl2e,
        (5, 3) => Op::Fldpi,
        (5, 4) => Op::Fldlg2,
        (5, 5) => Op::Fldln2,
        (6, 0) => Op::F2xm1,
        (6, 1) => Op::Fyl2x,
        (6, 2) => Op::Fptan,
        (6, 3) => Op::Fpatan,
        (6, 4) => Op::Fxtract,
        (6, 5) => Op::Fprem1,
        (6, 6) => Op::Fdecstp,
        (6, 7) => Op::Fincstp,
        (7, 0) => Op::Fprem,
        (7, 1) => Op::Fyl2xp1,
        (7, 2) => Op::Fsqrt,
        (7, 3) => Op::Fsincos,
        (7, 4) => Op::Frndint,
        (7, 5) => Op::Fscale,
        (7, 6) => Op::Fsin,
        (7, 7) => Op::Fcos,
        _ => return None,
    })
}

#![allow(dead_code)]

#[allow(dead_code)]
#[path = "../../../crates/formats/src/ppmd_units.rs"]
mod ppmd_units;

#[allow(dead_code)]
#[path = "../../../crates/formats/src/ppmd_model.rs"]
mod ppmd_model;

use ppmd_model::{BINARY_SCALE, Choice, PpmdModel, StateRecord, SymbolCoding, UnmaskedStates};
use ppmd_units::{Steps, Stop};

const TOP: u32 = 1 << 24;
const BOTTOM: u32 = 1 << 15;
const PPMD_FLAG: u8 = 0x80;
const RESET_FLAG: u8 = 0x20;
const ESCAPE_FLAG: u8 = 0x40;
pub const ESCAPE_AT_THE_START: u8 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PpmdSymbol {
    Byte(u8),
    EscapePastTheRoot,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PpmdHeader {
    pub order: u32,
    pub megabytes: Option<u8>,
    pub escape: Option<u8>,
}

impl PpmdHeader {
    #[must_use]
    pub const fn reset(order: u32, megabytes: u8) -> Self {
        Self {
            order,
            megabytes: Some(megabytes),
            escape: None,
        }
    }

    #[must_use]
    pub const fn continuing() -> Self {
        Self {
            order: 2,
            megabytes: None,
            escape: None,
        }
    }

    #[must_use]
    pub const fn with_escape(self, escape: u8) -> Self {
        Self {
            escape: Some(escape),
            ..self
        }
    }

    #[must_use]
    pub fn bytes(self) -> Vec<u8> {
        let field = if self.order <= 16 {
            self.order - 1
        } else {
            (self.order + 29) / 3
        };
        let mut flags = PPMD_FLAG | u8::try_from(field).unwrap();
        if self.megabytes.is_some() {
            flags |= RESET_FLAG;
        }
        if self.escape.is_some() {
            flags |= ESCAPE_FLAG;
        }
        let mut bytes = vec![flags];
        bytes.extend(self.megabytes);
        bytes.extend(self.escape);
        bytes
    }
}

pub struct PpmdEncoder {
    model: Option<(PpmdModel, Vec<u8>)>,
    pub escape: u8,
}

impl Default for PpmdEncoder {
    fn default() -> Self {
        Self::new()
    }
}

impl PpmdEncoder {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            model: None,
            escape: ESCAPE_AT_THE_START,
        }
    }

    pub fn model_restarted(&mut self, order: u32, megabytes: u8) {
        let size = (u32::from(megabytes) + 1) << 20;
        let mut heap = vec![0u8; usize::try_from(size).unwrap()];
        let mut model = PpmdModel::new(size);
        model.started(&mut heap, order, &mut Free).unwrap();
        self.model = Some((model, heap));
    }

    pub fn block(&mut self, header: PpmdHeader, symbols: &[PpmdSymbol]) -> Vec<u8> {
        if let Some(megabytes) = header.megabytes {
            self.model_restarted(header.order, megabytes);
        }
        if let Some(escape) = header.escape {
            self.escape = escape;
        }
        let mut bytes = header.bytes();
        bytes.extend(self.coded(symbols));
        bytes
    }

    pub fn coded(&mut self, symbols: &[PpmdSymbol]) -> Vec<u8> {
        let (model, heap) = self.model.as_mut().unwrap();
        let mut coder = Encoding {
            low: 0,
            range: u32::MAX,
            output: Vec::new(),
            wanted: PpmdSymbol::EscapePastTheRoot,
        };
        for symbol in symbols {
            coder.wanted = *symbol;
            let written = model.coded(heap, &mut coder).unwrap();
            match symbol {
                PpmdSymbol::Byte(byte) => assert_eq!(written, Some(*byte)),
                PpmdSymbol::EscapePastTheRoot => {
                    assert_eq!(written, None);
                    break;
                }
            }
        }
        coder.flushed()
    }

    #[must_use]
    pub fn text(&self, bytes: &[u8]) -> Vec<PpmdSymbol> {
        let mut symbols = Vec::new();
        for byte in bytes {
            symbols.push(PpmdSymbol::Byte(*byte));
            if *byte == self.escape {
                symbols.push(PpmdSymbol::Byte(1));
            }
        }
        symbols
    }

    #[must_use]
    pub fn escaped(&self, code: &[u8]) -> Vec<PpmdSymbol> {
        let mut symbols = vec![PpmdSymbol::Byte(self.escape)];
        symbols.extend(code.iter().map(|byte| PpmdSymbol::Byte(*byte)));
        symbols
    }

    #[must_use]
    pub fn end_of_file(&self) -> Vec<PpmdSymbol> {
        self.escaped(&[2])
    }

    #[must_use]
    pub fn back_to_lz(&self) -> Vec<PpmdSymbol> {
        self.escaped(&[0])
    }

    #[must_use]
    pub fn matched(&self, length: usize, distance: u32) -> Vec<PpmdSymbol> {
        let distance = (distance - 2).to_be_bytes();
        self.escaped(&[
            4,
            distance[1],
            distance[2],
            distance[3],
            u8::try_from(length - 32).unwrap(),
        ])
    }

    #[must_use]
    pub fn run(&self, length: usize) -> Vec<PpmdSymbol> {
        self.escaped(&[5, u8::try_from(length - 4).unwrap()])
    }

    #[must_use]
    pub fn filter(&self, record: &[u8]) -> Vec<PpmdSymbol> {
        let mut code = vec![3];
        code.extend_from_slice(record);
        self.escaped(&code)
    }
}

struct Free;

impl Steps for Free {
    fn take(&mut self, _steps: u32) -> Result<(), Stop> {
        Ok(())
    }
}

struct Encoding {
    low: u32,
    range: u32,
    output: Vec<u8>,
    wanted: PpmdSymbol,
}

impl Encoding {
    fn wants(&self, symbol: u8) -> bool {
        self.wanted == PpmdSymbol::Byte(symbol)
    }

    fn normalised(&mut self) {
        loop {
            if self.low ^ self.low.wrapping_add(self.range) >= TOP {
                if self.range >= BOTTOM {
                    return;
                }
                self.range = self.low.wrapping_neg() & (BOTTOM - 1);
                assert_ne!(self.range, 0);
            }
            self.output.push(u8::try_from(self.low >> 24).unwrap());
            self.range <<= 8;
            self.low <<= 8;
        }
    }

    fn flushed(mut self) -> Vec<u8> {
        for _ in 0..4 {
            self.output.push(u8::try_from(self.low >> 24).unwrap());
            self.low <<= 8;
        }
        self.output
    }

    fn among(&mut self, choices: impl Iterator<Item = (u8, u32)>, total: u32) -> Choice {
        self.range /= total;
        let mut below = 0u32;
        for (index, (symbol, frequency)) in choices.enumerate() {
            if frequency != 0 && self.wants(symbol) {
                self.low = self.low.wrapping_add(below.wrapping_mul(self.range));
                self.range = self.range.wrapping_mul(frequency);
                self.normalised();
                return Choice::Found(index);
            }
            below += frequency;
        }
        self.low = self.low.wrapping_add(below.wrapping_mul(self.range));
        self.range = self.range.wrapping_mul(total - below);
        Choice::Escaped
    }
}

impl Steps for Encoding {
    fn take(&mut self, _steps: u32) -> Result<(), Stop> {
        Ok(())
    }
}

impl SymbolCoding for Encoding {
    fn one_of_two(&mut self, symbol: u8, probability: u32) -> Result<bool, Stop> {
        let bound = (self.range >> 14) * probability;
        if self.wants(symbol) {
            self.range = bound;
            self.normalised();
            return Ok(true);
        }
        self.low = self.low.wrapping_add(bound);
        self.range = (self.range & !(BINARY_SCALE - 1)) - bound;
        Ok(false)
    }

    fn among_all(&mut self, states: &[StateRecord], total: u32) -> Result<Choice, Stop> {
        let choices = states.iter().map(|state| (state[0], u32::from(state[1])));
        Ok(self.among(choices, total))
    }

    fn among_the_unmasked(&mut self, unmasked: &UnmaskedStates<'_>) -> Result<Choice, Stop> {
        let choices = unmasked.states.iter().map(|state| {
            let frequency = state[1] & unmasked.mask[usize::from(state[0])];
            (state[0], u32::from(frequency))
        });
        Ok(self.among(choices, unmasked.total))
    }

    fn after_an_escape(&mut self) -> Result<(), Stop> {
        self.normalised();
        Ok(())
    }
}

use crate::xml::transcoded::Written;

const BYTE_ORDER_MARK: u32 = 0xfeff;
const HIGH_SURROGATES: std::ops::RangeInclusive<u32> = 0xd800..=0xdbff;
const LOW_SURROGATES: std::ops::RangeInclusive<u32> = 0xdc00..=0xdfff;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Order {
    LeastFirst,
    MostFirst,
    ByItsMark,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Unit {
    TwoBytes,
    TwoBytesAndSurrogates,
    FourBytes,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Wide {
    unit: Unit,
    order: Order,
}

impl Wide {
    pub const UCS_2_LEAST_FIRST: Self = Self::of(Unit::TwoBytes, Order::LeastFirst);
    pub const UCS_2_MOST_FIRST: Self = Self::of(Unit::TwoBytes, Order::MostFirst);
    pub const UCS_2_BY_ITS_MARK: Self = Self::of(Unit::TwoBytes, Order::ByItsMark);
    pub const UTF_16_LEAST_FIRST: Self = Self::of(Unit::TwoBytesAndSurrogates, Order::LeastFirst);
    pub const UTF_16_MOST_FIRST: Self = Self::of(Unit::TwoBytesAndSurrogates, Order::MostFirst);
    pub const UTF_32_LEAST_FIRST: Self = Self::of(Unit::FourBytes, Order::LeastFirst);
    pub const UTF_32_MOST_FIRST: Self = Self::of(Unit::FourBytes, Order::MostFirst);
    pub const UTF_32_BY_ITS_MARK: Self = Self::of(Unit::FourBytes, Order::ByItsMark);

    const fn of(unit: Unit, order: Order) -> Self {
        Self { unit, order }
    }

    pub fn is_in_two_bytes(self) -> bool {
        self.unit != Unit::FourBytes
    }

    pub fn goes_on_from(self, before: Self) -> bool {
        let order_without_a_mark = |order| match order {
            Order::MostFirst => Order::MostFirst,
            Order::LeastFirst | Order::ByItsMark => Order::LeastFirst,
        };
        self.is_in_two_bytes() == before.is_in_two_bytes()
            && order_without_a_mark(self.order) == order_without_a_mark(before.order)
    }
}

pub struct WideReading {
    wide: Wide,
    held: [u8; 4],
    held_bytes: usize,
    high_surrogate: Option<u32>,
}

impl WideReading {
    pub const fn of(wide: Wide) -> Self {
        Self {
            wide,
            held: [0; 4],
            held_bytes: 0,
            high_surrogate: None,
        }
    }

    pub const fn is_between_characters(&self) -> bool {
        self.held_bytes == 0 && self.high_surrogate.is_none()
    }

    pub fn read(&mut self, byte: u8, written: &mut Written) {
        if let Some(place) = self.held.get_mut(self.held_bytes) {
            *place = byte;
        }
        self.held_bytes = self.held_bytes.saturating_add(1);
        let [first, second, third, fourth] = self.held;
        let (least_first, most_first) = match self.wide.unit {
            Unit::FourBytes if self.held_bytes == 4 => (
                u32::from_le_bytes([first, second, third, fourth]),
                u32::from_be_bytes([first, second, third, fourth]),
            ),
            Unit::TwoBytes | Unit::TwoBytesAndSurrogates if self.held_bytes == 2 => (
                u32::from(u16::from_le_bytes([first, second])),
                u32::from(u16::from_be_bytes([first, second])),
            ),
            Unit::FourBytes | Unit::TwoBytes | Unit::TwoBytesAndSurrogates => return,
        };
        self.held_bytes = 0;
        let unit = match self.wide.order {
            Order::LeastFirst => least_first,
            Order::MostFirst => most_first,
            Order::ByItsMark => {
                let is_marked = least_first == BYTE_ORDER_MARK || most_first == BYTE_ORDER_MARK;
                self.wide.order = if most_first == BYTE_ORDER_MARK {
                    Order::MostFirst
                } else {
                    Order::LeastFirst
                };
                if is_marked {
                    return;
                }
                least_first
            }
        };
        self.a_unit(unit, written);
    }

    fn a_unit(&mut self, unit: u32, written: &mut Written) {
        let is_among_surrogates = self.wide.unit == Unit::TwoBytesAndSurrogates;
        if let Some(high) = self.high_surrogate.take() {
            if LOW_SURROGATES.contains(&unit) {
                let character = ((high & 0x3ff) << 10 | (unit & 0x3ff)).saturating_add(0x1_0000);
                Self::a_character(character, written);
                return;
            }
            written.malformed();
        }
        if is_among_surrogates && HIGH_SURROGATES.contains(&unit) {
            self.high_surrogate = Some(unit);
        } else {
            Self::a_character(unit, written);
        }
    }

    fn a_character(character: u32, written: &mut Written) {
        match char::from_u32(character) {
            Some(character) => written.character(character),
            None => written.malformed(),
        }
    }
}

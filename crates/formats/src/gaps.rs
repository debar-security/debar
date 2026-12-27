use debar_image::FoundBy;
use debar_platform::input::InputError;

use crate::accounts::AfterTheWindow;
use crate::charged_list::{ChargedItems, ChargedList};
use crate::context::{LARGEST_OBJECT_LEFT_UNSCANNED, ModuleContext};
use crate::little_endian::read_within;
use crate::module::{ModuleError, ModuleOutput, ObjectWindow, Part, PartBytes, PartRole};
use crate::object::Object;
use crate::read_ahead::ReadAhead;

const GAPS_LISTED_AT_FIRST: usize = 1024;
const GAPS_LISTED_AT_ONCE_AFTER_MANY: usize = 1 << 16;
const LOOKED_AT_ONCE: u64 = 8192;
const LOOKED_AT_FOR_A_UNIT: u64 = 8;
const UNITS_FOR_A_FEW_BYTES: u64 = 8;

pub struct Gaps {
    looked_in: ObjectWindow,
    then_in: ObjectWindow,
    listed: Option<ChargedItems<ObjectWindow>>,
    found_without_room_to_list_it: Option<ObjectWindow>,
    listed_at_once: usize,
    of_a_few_bytes: OfAFewBytes,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OfAFewBytes {
    PassedOver,
    ListedToo,
}

impl Gaps {
    pub const fn in_the_window(looked_in: ObjectWindow) -> Self {
        Self::in_both_windows([looked_in, what_follows(looked_in.end(), looked_in.end())])
    }

    pub const fn in_both_windows(windows: [ObjectWindow; 2]) -> Self {
        let [looked_in, then_in] = windows;
        Self {
            looked_in,
            then_in,
            listed: None,
            found_without_room_to_list_it: None,
            listed_at_once: GAPS_LISTED_AT_FIRST,
            of_a_few_bytes: OfAFewBytes::PassedOver,
        }
    }

    pub fn however_small_in(windows: [ObjectWindow; 2]) -> Self {
        Self {
            of_a_few_bytes: OfAFewBytes::ListedToo,
            ..Self::in_both_windows(windows)
        }
    }

    pub fn next(&mut self, context: &ModuleContext) -> Result<Option<ObjectWindow>, ModuleError> {
        if let Some(gap) = self.next_listed() {
            return Ok(Some(gap));
        }
        self.list_more(context)?;
        if let Some(gap) = self.next_listed() {
            return Ok(Some(gap));
        }
        if self.then_in.length == 0 {
            return Ok(None);
        }
        self.looked_in = std::mem::replace(
            &mut self.then_in,
            ObjectWindow {
                offset: 0,
                length: 0,
            },
        );
        self.list_more(context)?;
        Ok(self.next_listed())
    }

    fn next_listed(&mut self) -> Option<ObjectWindow> {
        self.listed
            .as_mut()
            .and_then(Iterator::next)
            .or_else(|| self.found_without_room_to_list_it.take())
    }

    fn list_more(&mut self, context: &ModuleContext) -> Result<(), ModuleError> {
        let Some(accounts) = context.accounts() else {
            return Ok(());
        };
        if self.looked_in.length == 0 {
            return Ok(());
        }
        let end = self.looked_in.end();
        let mut looked_up_to = end;
        let listed_at_once = self.listed_at_once;
        self.listed_at_once = listed_at_once
            .saturating_mul(2)
            .min(GAPS_LISTED_AT_ONCE_AFTER_MANY);
        self.listed = None;
        let mut listed = ChargedList::within(context.regenerated_reading());
        let without_room = &mut self.found_without_room_to_list_it;
        let every_gap_counts = self.of_a_few_bytes == OfAFewBytes::ListedToo;
        accounts.each_gap_in(self.looked_in, &mut |gap| {
            let counts = every_gap_counts || gap.length > LARGEST_OBJECT_LEFT_UNSCANNED;
            if counts && !listed.pushed(gap) {
                *without_room = Some(gap);
            } else if listed.len() < listed_at_once {
                return AfterTheWindow::GoOn;
            }
            looked_up_to = gap.end();
            AfterTheWindow::Stop
        })?;
        self.listed = Some(listed.into_items());
        self.looked_in = ObjectWindow {
            offset: looked_up_to,
            length: end.saturating_sub(looked_up_to),
        };
        Ok(())
    }
}

pub const fn what_follows(offset: u64, end: u64) -> ObjectWindow {
    ObjectWindow {
        offset,
        length: end.saturating_sub(offset),
    }
}

pub fn holds_unlike_bytes(object: &Object<'_>, window: ObjectWindow) -> Result<bool, InputError> {
    if window.length > LARGEST_OBJECT_LEFT_UNSCANNED {
        return holds_more_than_padding(object, window);
    }
    object
        .work()
        .charge_within_the_budget(UNITS_FOR_A_FEW_BYTES)?;
    let bytes = read_within(object, window.offset, window.length)?.unwrap_or_default();
    Ok(bytes.iter().any(|byte| Some(byte) != bytes.first()))
}

pub fn holds_more_than_padding(
    object: &Object<'_>,
    window: ObjectWindow,
) -> Result<bool, InputError> {
    if window.length <= LARGEST_OBJECT_LEFT_UNSCANNED {
        return Ok(false);
    }
    let mut ahead = ReadAhead::of(object.clone(), LOOKED_AT_ONCE);
    let mut at = window.offset;
    let mut repeated = None;
    while at < window.end() {
        ahead.refill(at)?;
        ahead.charge(LOOKED_AT_ONCE.div_ceil(LOOKED_AT_FOR_A_UNIT))?;
        let held = ahead.as_much_as_is_held(at);
        let wanted = usize::try_from(window.end().saturating_sub(at)).unwrap_or(usize::MAX);
        let held = held.get(..wanted).unwrap_or(held);
        let Some(start) = held.first() else {
            return Ok(false);
        };
        let repeated = *repeated.get_or_insert(*start);
        if held.iter().any(|byte| *byte != repeated) {
            return Ok(true);
        }
        at = at.saturating_add(u64::try_from(held.len()).unwrap_or(u64::MAX));
    }
    Ok(false)
}

pub const fn scanned_by_debar_alone<'o>(window: ObjectWindow) -> ModuleOutput<'o> {
    ModuleOutput::Part(Part {
        bytes: PartBytes::Window {
            offset: window.offset,
            length: window.length,
        },
        role: PartRole::Child {
            kind: None,
            found_by: FoundBy::DebarAlone,
        },
    })
}

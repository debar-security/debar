use std::rc::Rc;

use crate::charged_list::ChargedList;
use crate::held_bytes::BoundedMemory;
use crate::module::ObjectWindow;

#[derive(Clone)]
pub struct ObjectWindows(Held);

#[derive(Clone)]
enum Held {
    None,
    One(ObjectWindow),
    Several(Rc<ChargedList<ObjectWindow>>),
}

impl ObjectWindows {
    #[must_use]
    pub const fn none() -> Self {
        Self(Held::None)
    }

    #[must_use]
    pub const fn one(only: ObjectWindow) -> Self {
        Self(Held::One(only))
    }

    #[must_use]
    pub fn held_within(
        memory: &BoundedMemory,
        windows: impl IntoIterator<Item = ObjectWindow>,
    ) -> Option<Self> {
        let mut listed = ChargedList::within(memory);
        for window in windows {
            if !listed.pushed(window) {
                return None;
            }
        }
        Some(Self::listed(listed))
    }

    pub(crate) fn listed(windows: ChargedList<ObjectWindow>) -> Self {
        match windows.as_slice() {
            [] => Self::none(),
            [only] => Self::one(*only),
            _ => Self(Held::Several(Rc::new(windows))),
        }
    }

    #[must_use]
    pub fn as_slice(&self) -> &[ObjectWindow] {
        match &self.0 {
            Held::None => &[],
            Held::One(only) => std::slice::from_ref(only),
            Held::Several(windows) => windows.as_slice(),
        }
    }
}

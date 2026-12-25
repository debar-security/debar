use debar_image::ObjectKind;
use debar_platform::input::InputError;

use crate::arj::an_arj_stands_unopened_in;
use crate::module::ObjectWindow;
use crate::object::Object;

pub type StandsUnopenedIn = fn(&Object<'_>, ObjectWindow) -> Result<bool, InputError>;

const FORMATS_THAT_ANSWER: [(ObjectKind, StandsUnopenedIn); 1] =
    [(ObjectKind::ArjSelfExtracting, an_arj_stands_unopened_in)];

#[must_use]
pub fn stands_unopened(found_as: ObjectKind) -> Option<StandsUnopenedIn> {
    FORMATS_THAT_ANSWER
        .iter()
        .find(|(kind, _)| *kind == found_as)
        .map(|(_, answers)| *answers)
}

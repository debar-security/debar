use std::cell::Cell;
use std::rc::Rc;

use debar_image::FoundBy;
use debar_platform::input::ObjectBytes;

use crate::beyond_the_reference::contained_beyond_the_reference;
use crate::context::ModuleContext;
use crate::limits::Limit;
use crate::mail::content_left::{ContentLeft, Decoded};
use crate::mail::handed_on::{HandedOn, Reading};
use crate::module::{ModuleError, Part};
use crate::object::Object;

#[derive(Clone, Default)]
pub struct Accounts {
    forgotten: Rc<Cell<bool>>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct AlreadyScanned(());

impl AlreadyScanned {
    pub fn in_a_part_handed_on(
        parts: &HandedOn,
        content: &ContentLeft,
        starts: u64,
    ) -> Option<Self> {
        let reached =
            parts.reached_from_between(content.from, starts, reading_of(content.decoded))?;
        (reached >= content.to).then_some(Self(()))
    }

    pub fn as_the_text_of_the_object(object: &Object<'_>, content: &ContentLeft) -> Option<Self> {
        (content.decoded == Decoded::AsWritten && content.to <= object.length()).then_some(Self(()))
    }
}

pub const fn reading_of(decoded: Decoded) -> Reading {
    match decoded {
        Decoded::AsWritten => Reading::AsWritten,
        Decoded::Base64
        | Decoded::Base64StartedAgainAfterPadding
        | Decoded::Base64WithPaddingPassedOver => Reading::Base64,
        Decoded::QuotedPrintable => Reading::QuotedPrintable,
        Decoded::Uuencoded => Reading::Uuencoded,
        Decoded::YEnc => Reading::YEnc,
    }
}

#[must_use]
pub struct Unaccounted<C> {
    content: Option<C>,
    accounts: Accounts,
}

impl Accounts {
    pub fn found<C>(&self, content: C) -> Unaccounted<C> {
        Unaccounted {
            content: Some(content),
            accounts: self.clone(),
        }
    }

    pub fn any_was_forgotten(&self) -> bool {
        self.forgotten.take()
    }
}

impl<C> Unaccounted<C> {
    pub const fn content(&self) -> Option<&C> {
        self.content.as_ref()
    }

    pub fn already_scanned(mut self, _: AlreadyScanned) {
        self.content = None;
    }

    pub fn left_out_beyond_the_reference(mut self, limit: Limit, context: &mut ModuleContext) {
        self.content = None;
        context.reached_beyond_the_reference(limit);
    }

    pub fn handed_on_beyond_the_reference<'o>(
        mut self,
        made: Result<Part<'o>, ModuleError>,
        context: &mut ModuleContext,
    ) -> Result<Option<Part<'o>>, ModuleError> {
        self.content = None;
        contained_beyond_the_reference(FoundBy::DebarAlone, made, context)
    }
}

impl<C> Drop for Unaccounted<C> {
    fn drop(&mut self) {
        if self.content.is_some() {
            self.accounts.forgotten.set(true);
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use debar_matching::WorkMeter;

    use super::*;
    use crate::encoded_lines::line_decoding::Decoding;
    use crate::held_bytes::BoundedMemory;
    use crate::lines_read::ReadBecause;
    use crate::mail::output::Output;
    use crate::mail::stored::{LinesGiven, Mark, Span, Storing};

    const ENDS: u64 = 100;

    fn content(decoded: Decoded) -> ContentLeft {
        ContentLeft {
            from: 10,
            to: ENDS,
            decoded,
            is_a_message: false,
            because: ReadBecause::ItMayBeReadSoToo,
        }
    }

    fn base64_handed_on(given: LinesGiven) -> HandedOn {
        let mut parts = HandedOn::within(&BoundedMemory::bounded_by(None));
        let lines = Span {
            from: Mark {
                position: 12,
                storing: Storing::reading_headers(),
            },
            to: ENDS,
        };
        parts.record(
            &Output::Lines {
                lines,
                decoding: Decoding::Base64,
            },
            given,
        );
        parts.sorted().unwrap()
    }

    #[test]
    fn content_dropped_without_an_account_is_forgotten_until_asked_about_once() {
        let accounts = Accounts::default();
        drop(accounts.found(()));
        assert!(accounts.any_was_forgotten());
        assert!(!accounts.any_was_forgotten());
    }

    #[test]
    fn content_shown_to_be_scanned_is_not_forgotten() {
        let accounts = Accounts::default();
        let found = content(Decoded::Base64);
        let parts = base64_handed_on(LinesGiven::EveryLine { up_to: ENDS });
        let scanned = AlreadyScanned::in_a_part_handed_on(&parts, &found, 15).unwrap();
        accounts.found(found).already_scanned(scanned);
        assert!(!accounts.any_was_forgotten());
    }

    #[test]
    fn only_a_part_that_gave_every_line_of_the_content_the_same_way_shows_it_scanned() {
        let shown = |parts: &HandedOn, decoded, starts| {
            AlreadyScanned::in_a_part_handed_on(parts, &content(decoded), starts).is_some()
        };
        let whole = base64_handed_on(LinesGiven::EveryLine { up_to: ENDS });
        assert!(shown(&whole, Decoded::Base64, 15));
        assert!(!shown(&whole, Decoded::AsWritten, 15));
        assert!(!shown(&whole, Decoded::Base64, 11));
        assert!(!shown(
            &base64_handed_on(LinesGiven::EveryLine { up_to: ENDS - 1 }),
            Decoded::Base64,
            15
        ));
        assert!(!shown(
            &base64_handed_on(LinesGiven::NotEveryLine),
            Decoded::Base64,
            15
        ));
    }

    #[test]
    fn a_part_shows_its_content_scanned_whatever_was_handed_on_before_it() {
        let mut parts = HandedOn::within(&BoundedMemory::bounded_by(None));
        for (position, to, decoding) in [
            (40, 60, Decoding::Base64),
            (12, ENDS, Decoding::Base64),
            (70, 90, Decoding::AsWritten),
            (12, ENDS, Decoding::AsWritten),
        ] {
            let lines = Span {
                from: Mark {
                    position,
                    storing: Storing::reading_headers(),
                },
                to,
            };
            parts.record(
                &Output::Lines { lines, decoding },
                LinesGiven::EveryLine { up_to: to },
            );
        }
        let parts = parts.sorted().unwrap();
        for decoded in [Decoded::Base64, Decoded::AsWritten] {
            assert!(AlreadyScanned::in_a_part_handed_on(&parts, &content(decoded), 15).is_some());
        }
    }

    #[test]
    fn the_objects_own_bytes_show_only_text_as_written_inside_it_scanned() {
        let object = Object::held(vec![b'a'; 100], WorkMeter::unlimited());
        let shown = |found: &ContentLeft| {
            AlreadyScanned::as_the_text_of_the_object(&object, found).is_some()
        };
        assert!(shown(&content(Decoded::AsWritten)));
        assert!(!shown(&content(Decoded::Base64)));
        assert!(!shown(&ContentLeft {
            to: ENDS + 1,
            ..content(Decoded::AsWritten)
        }));
    }
}

use crate::regular_expression_items::{Condition, Conditional, Group, Item, ReferenceTarget};
use crate::regular_expression_numbers::{LARGEST_GROUP_NUMBER, number_at_the_start};
use crate::regular_expression_options::Options;
use crate::regular_expression_reader::{Atom, GroupNumbers, Reader};
use crate::regular_expression_syntax::{MalformedRegularExpression, UnsupportedConstruct};

const LIBRARY_VERSION: (u32, u32) = (10, 46);
const LARGEST_VERSION: u32 = 1_000;
const MOST_BRANCHES: usize = 2;
const SHORTEST_VERSION_CONDITION: usize = 10;

enum Asked<'p> {
    ForNothing,
    Whether(Condition<'p>),
}

impl<'p> Reader<'p> {
    pub(crate) fn conditional(
        &mut self,
        options: Options,
    ) -> Result<Atom<'p>, MalformedRegularExpression> {
        let (asked, branches) = self.within_parentheses(|reader| {
            let asked = reader.condition(options)?;
            let mut scoped = options;
            let branches = reader.branches(&mut scoped, &GroupNumbers::GoOn)?;
            Ok((asked, branches))
        })?;
        let most_branches = match asked {
            Asked::ForNothing => 1,
            Asked::Whether(_) => MOST_BRANCHES,
        };
        if branches.len() > most_branches {
            return Err(MalformedRegularExpression::TooManyConditionalBranches);
        }
        if let Asked::Whether(condition) = &asked
            && !matches!(condition, Condition::Decided(_))
        {
            self.note(UnsupportedConstruct::Conditional);
        }
        Ok(Atom::Repeatable(match asked {
            Asked::ForNothing => Item::Defined(branches),
            Asked::Whether(condition) => Item::Conditional(Box::new(Conditional {
                condition,
                branches,
            })),
        }))
    }

    fn condition(&mut self, options: Options) -> Result<Asked<'p>, MalformedRegularExpression> {
        let malformed = MalformedRegularExpression::MalformedCondition;
        if matches!(self.peek(), Some(b'?' | b'*')) {
            self.step_back();
            return Ok(Asked::Whether(Condition::Look(
                self.assertion_condition(options)?,
            )));
        }
        let condition = if let Some(group) = self.signed_number(LARGEST_GROUP_NUMBER)? {
            if group == 0 {
                return Err(MalformedRegularExpression::ReferenceToNoGroup);
            }
            let target = ReferenceTarget::Number(group);
            self.refer_to(target);
            Condition::Captured(target)
        } else if self.rest().len() >= SHORTEST_VERSION_CONDITION
            && self.rest().starts_with(b"VERSION")
            && self.peek_at(b"VERSION".len()) != Some(b')')
        {
            self.advance(b"VERSION".len());
            Condition::Decided(self.version_condition()?)
        } else {
            return self.named_condition();
        };
        if self.next() != Some(b')') {
            return Err(malformed);
        }
        Ok(Asked::Whether(condition))
    }

    fn named_condition(&mut self) -> Result<Asked<'p>, MalformedRegularExpression> {
        if self.take(b"R&") {
            let name = self.name_ending_with(b')')?;
            self.refer_to(ReferenceTarget::Name(name));
            return Ok(Asked::Whether(Condition::InACallOf(name)));
        }
        let quoted = match self.peek() {
            Some(b'<') => Some(b'>'),
            Some(b'\'') => Some(b'\''),
            _ => None,
        };
        if let Some(terminator) = quoted {
            self.advance(1);
            let name = self.name_ending_with(terminator)?;
            let target = ReferenceTarget::Name(name);
            self.refer_to(target);
            return if self.next() == Some(b')') {
                Ok(Asked::Whether(Condition::Captured(target)))
            } else {
                Err(MalformedRegularExpression::MalformedCondition)
            };
        }
        let name = self.name_ending_with(b')')?;
        if name == b"DEFINE" {
            return Ok(Asked::ForNothing);
        }
        let digits = name.strip_prefix(b"R");
        if let Some(digits) = digits.filter(|digits| digits.iter().all(u8::is_ascii_digit)) {
            let group = if digits.is_empty() {
                Some(0)
            } else {
                number_at_the_start(digits, LARGEST_GROUP_NUMBER).0
            };
            self.refer_to_name(name, group);
            return Ok(Asked::Whether(Condition::CapturedOrInACall {
                name,
                group: group.filter(|group| *group > 0),
            }));
        }
        let target = ReferenceTarget::Name(name);
        self.refer_to(target);
        Ok(Asked::Whether(Condition::Captured(target)))
    }

    fn version_condition(&mut self) -> Result<bool, MalformedRegularExpression> {
        let malformed = MalformedRegularExpression::MalformedCondition;
        let or_later = self.take(b">");
        if !self.take(b"=") {
            return Err(malformed);
        }
        let (major, length) = number_at_the_start(self.rest(), LARGEST_VERSION);
        let major = major.filter(|_| length > 0).ok_or(malformed)?;
        self.advance(length);
        let mut minor = 0u32;
        if self.take(b".") {
            let tens = self.version_digit().ok_or(malformed)?;
            let units = self.version_digit().unwrap_or(0);
            minor = tens.saturating_mul(10).saturating_add(units);
        }
        Ok(if or_later {
            LIBRARY_VERSION >= (major, minor)
        } else {
            LIBRARY_VERSION == (major, minor)
        })
    }

    fn version_digit(&mut self) -> Option<u32> {
        let digit = char::from(self.peek()?).to_digit(10)?;
        self.advance(1);
        Some(digit)
    }

    fn assertion_condition(
        &mut self,
        options: Options,
    ) -> Result<Group<'p>, MalformedRegularExpression> {
        let malformed = MalformedRegularExpression::MalformedCondition;
        let mut after_a_callout = false;
        loop {
            self.skip_what_means_nothing(options)?;
            if self.quoting || !self.take(b"(") {
                return Err(malformed);
            }
            let mut scoped = options;
            let is_a_callout = self.rest().starts_with(b"?C");
            match self.group(&mut scoped)? {
                Atom::Repeatable(Item::Group(group)) if group.kind.is_a_lookaround() => {
                    return Ok(group);
                }
                Atom::Nothing if is_a_callout && !after_a_callout => after_a_callout = true,
                _ => return Err(malformed),
            }
        }
    }
}

use crate::regular_expression_items::{Group, GroupKind, Item, ReferenceTarget};
use crate::regular_expression_numbers::{LARGEST_GROUP_NUMBER, number_at_the_start};
use crate::regular_expression_options::Options;
use crate::regular_expression_reader::{Atom, GroupNumbers, Reader};
use crate::regular_expression_syntax::{MalformedRegularExpression, UnsupportedConstruct};

const LARGEST_CALLOUT: u32 = 255;
const MOST_NAMES: usize = 10_000;
const OPENINGS_OF_A_CONDITION_THAT_LOOKS_AROUND: [&[u8]; 12] = [
    b"(?=",
    b"(?!",
    b"(?<=",
    b"(?<!",
    b"(*pla:",
    b"(*nla:",
    b"(*plb:",
    b"(*nlb:",
    b"(*positive_lookahead:",
    b"(*negative_lookahead:",
    b"(*positive_lookbehind:",
    b"(*negative_lookbehind:",
];
const CALLOUT_DELIMITERS: [(u8, u8); 8] = [
    (b'`', b'`'),
    (b'\'', b'\''),
    (b'"', b'"'),
    (b'^', b'^'),
    (b'%', b'%'),
    (b'#', b'#'),
    (b'$', b'$'),
    (b'{', b'}'),
];

impl<'p> Reader<'p> {
    pub(crate) fn group(
        &mut self,
        options: &mut Options,
    ) -> Result<Atom<'p>, MalformedRegularExpression> {
        match self.peek() {
            Some(b'*') => return self.worded_group(*options),
            Some(b'?') => self.advance(1),
            _ => return self.capture(None, *options),
        }
        let kind = self
            .next()
            .ok_or(MalformedRegularExpression::UnmatchedOpeningParenthesis)?;
        let next = self.peek();
        match kind {
            b'>' => self.group_of(GroupKind::Atomic, *options),
            b'=' | b'!' => {
                let negated = kind == b'!';
                self.group_of(GroupKind::Lookahead { negated }, *options)
            }
            b'*' => self.non_atomic_assertion(*options),
            b'<' if matches!(next, Some(b'=' | b'!')) => {
                self.advance(1);
                let negated = next == Some(b'!');
                self.group_of(GroupKind::Lookbehind { negated }, *options)
            }
            b'<' if next == Some(b'*') => {
                self.advance(1);
                self.non_atomic_assertion(*options)
            }
            b'<' => self.named_capture(b'>', *options),
            b'\'' => self.named_capture(b'\'', *options),
            b'P' => match self.next() {
                Some(b'<') => self.named_capture(b'>', *options),
                Some(b'=') => {
                    let name = self.name_ending_with(b')')?;
                    Ok(self.reference(ReferenceTarget::Name(name), *options))
                }
                Some(b'>') => {
                    let name = self.name_ending_with(b')')?;
                    Ok(self.call(ReferenceTarget::Name(name)))
                }
                _ => Err(MalformedRegularExpression::MalformedGroupName),
            },
            b'&' => {
                let name = self.name_ending_with(b')')?;
                Ok(self.call(ReferenceTarget::Name(name)))
            }
            b'R' => {
                self.closing_parenthesis()?;
                Ok(self.call(ReferenceTarget::Number(0)))
            }
            b'0'..=b'9' | b'+' => self.numbered_call(),
            b'-' if next.is_some_and(|byte| byte.is_ascii_digit()) => self.numbered_call(),
            b'C' => self.callout(),
            b'(' => self.conditional(*options),
            b'[' => {
                let bytes = self.extended_class(*options)?;
                Ok(Atom::Repeatable(Item::Byte(bytes)))
            }
            b'|' => {
                self.groups_share_numbers = true;
                self.group_numbered(
                    GroupKind::Plain,
                    *options,
                    &GroupNumbers::RestartInEachBranch,
                )
            }
            _ => {
                self.step_back();
                self.option_setting(options)
            }
        }
    }

    fn closing_parenthesis(&mut self) -> Result<(), MalformedRegularExpression> {
        if self.next() == Some(b')') {
            Ok(())
        } else {
            Err(MalformedRegularExpression::UnmatchedOpeningParenthesis)
        }
    }

    fn group_of(
        &mut self,
        kind: GroupKind,
        options: Options,
    ) -> Result<Atom<'p>, MalformedRegularExpression> {
        self.group_numbered(kind, options, &GroupNumbers::GoOn)
    }

    fn group_numbered(
        &mut self,
        kind: GroupKind,
        options: Options,
        numbers: &GroupNumbers,
    ) -> Result<Atom<'p>, MalformedRegularExpression> {
        let branches = self.within_parentheses(|reader| {
            let mut scoped = options;
            reader.branches(&mut scoped, numbers)
        })?;
        Ok(Atom::Repeatable(Item::Group(Group { kind, branches })))
    }

    fn capture(
        &mut self,
        name: Option<&'p [u8]>,
        options: Options,
    ) -> Result<Atom<'p>, MalformedRegularExpression> {
        self.groups = self.groups.saturating_add(1);
        if self.groups > LARGEST_GROUP_NUMBER {
            return Err(MalformedRegularExpression::TooManyGroups);
        }
        let group = self.groups;
        if let Some(name) = name {
            self.name_the_group(name, group, options)?;
        }
        self.open_groups.push(group);
        let atom = self.group_of(GroupKind::Capture(group), options)?;
        self.open_groups.pop();
        Ok(atom)
    }

    fn name_the_group(
        &mut self,
        name: &'p [u8],
        group: u32,
        options: Options,
    ) -> Result<(), MalformedRegularExpression> {
        if let Some(known) = self.names.name_of(group) {
            return if known == name {
                Ok(())
            } else {
                Err(MalformedRegularExpression::GroupWithTwoNames)
            };
        }
        if !options.names_may_repeat && !self.names.groups_named(name).is_empty() {
            return Err(MalformedRegularExpression::DuplicateGroupName);
        }
        if self.names.count() >= MOST_NAMES {
            return Err(MalformedRegularExpression::TooManyGroups);
        }
        self.names.give(group, name);
        Ok(())
    }

    fn named_capture(
        &mut self,
        terminator: u8,
        options: Options,
    ) -> Result<Atom<'p>, MalformedRegularExpression> {
        let name = self.name_ending_with(terminator)?;
        self.capture(Some(name), options)
    }

    fn call(&mut self, target: ReferenceTarget<'p>) -> Atom<'p> {
        self.refer_to(target);
        self.note(UnsupportedConstruct::Recursion);
        Atom::Repeatable(Item::Unsupported)
    }

    fn numbered_call(&mut self) -> Result<Atom<'p>, MalformedRegularExpression> {
        self.step_back();
        let number = self
            .signed_number(LARGEST_GROUP_NUMBER)?
            .ok_or(MalformedRegularExpression::ReferenceToNoGroup)?;
        self.closing_parenthesis()?;
        Ok(self.call(ReferenceTarget::Number(number)))
    }

    fn non_atomic_assertion(
        &mut self,
        options: Options,
    ) -> Result<Atom<'p>, MalformedRegularExpression> {
        self.note(UnsupportedConstruct::NonAtomicAssertion);
        self.group_of(GroupKind::Lookahead { negated: false }, options)
    }

    fn conditional(&mut self, options: Options) -> Result<Atom<'p>, MalformedRegularExpression> {
        self.note(UnsupportedConstruct::Conditional);
        self.within_parentheses(|reader| {
            reader.condition(options)?;
            let mut scoped = options;
            reader.branches(&mut scoped, &GroupNumbers::GoOn)
        })?;
        Ok(Atom::Repeatable(Item::Unsupported))
    }

    fn condition(&mut self, options: Options) -> Result<(), MalformedRegularExpression> {
        if !matches!(self.peek(), Some(b'?' | b'*')) {
            return if self.skip_past(b')') {
                Ok(())
            } else {
                Err(MalformedRegularExpression::UnmatchedOpeningParenthesis)
            };
        }
        self.step_back();
        self.skip_what_means_nothing(options)?;
        if self.take(b"(?C") {
            self.callout()?;
            self.skip_what_means_nothing(options)?;
        }
        let looks_around = OPENINGS_OF_A_CONDITION_THAT_LOOKS_AROUND
            .iter()
            .any(|opening| self.rest().starts_with(opening));
        if self.quoting || !looks_around {
            return Err(MalformedRegularExpression::MalformedCondition);
        }
        self.advance(1);
        let mut scoped = options;
        self.group(&mut scoped).map(drop)
    }

    fn option_setting(
        &mut self,
        options: &mut Options,
    ) -> Result<Atom<'p>, MalformedRegularExpression> {
        let mut changed = *options;
        let mut turning_on = true;
        let mut hyphen_allowed = true;
        if self.take(b"^") {
            changed = Options {
                caseless: false,
                dot_all: false,
                multiline: false,
                extended: false,
                extended_in_classes: false,
                ..changed
            };
            hyphen_allowed = false;
        }
        let mut set = Options::default();
        let mut unset = Options::default();
        loop {
            let letter = self
                .next()
                .ok_or(MalformedRegularExpression::UnmatchedOpeningParenthesis)?;
            let named = if turning_on { &mut set } else { &mut unset };
            match letter {
                b'-' if hyphen_allowed => {
                    turning_on = false;
                    hyphen_allowed = false;
                }
                b'i' => named.caseless = true,
                b's' => named.dot_all = true,
                b'm' => named.multiline = true,
                b'n' | b'r' => self.note(UnsupportedConstruct::UnsupportedOption),
                b'U' => named.ungreedy = true,
                b'J' => {
                    self.note(UnsupportedConstruct::UnsupportedOption);
                    named.names_may_repeat = true;
                }
                b'x' => {
                    named.extended = true;
                    if self.take(b"x") {
                        named.extended_in_classes = true;
                    }
                }
                b'a' => {
                    self.note(UnsupportedConstruct::UnsupportedOption);
                    if matches!(self.peek(), Some(b'D' | b'P' | b'S' | b'T' | b'W')) {
                        self.advance(1);
                    }
                }
                b')' => {
                    *options = changed.with(set, unset);
                    return Ok(Atom::Nothing);
                }
                b':' => {
                    return self.group_of(GroupKind::Plain, changed.with(set, unset));
                }
                _ => return Err(MalformedRegularExpression::MalformedOption),
            }
        }
    }

    fn callout(&mut self) -> Result<Atom<'p>, MalformedRegularExpression> {
        self.note(UnsupportedConstruct::Callout);
        let malformed = MalformedRegularExpression::MalformedCallout;
        match self.peek() {
            Some(b')') => {}
            Some(b'0'..=b'9') => {
                let (number, length) = number_at_the_start(self.rest(), LARGEST_CALLOUT);
                number.ok_or(malformed)?;
                self.advance(length);
            }
            Some(first) => {
                let closing = CALLOUT_DELIMITERS
                    .iter()
                    .find(|(opening, _)| *opening == first)
                    .map(|(_, closing)| *closing)
                    .ok_or(malformed)?;
                self.advance(1);
                loop {
                    if self.next().ok_or(malformed)? == closing && !self.take(&[closing]) {
                        break;
                    }
                }
            }
            None => return Err(malformed),
        }
        if self.next() != Some(b')') {
            return Err(malformed);
        }
        Ok(Atom::Nothing)
    }

    fn worded_group(&mut self, options: Options) -> Result<Atom<'p>, MalformedRegularExpression> {
        self.note(UnsupportedConstruct::ControlVerb);
        self.advance(1);
        if self.peek().is_some_and(|byte| byte.is_ascii_lowercase()) {
            self.word();
            if self.next() != Some(b':') {
                return Err(MalformedRegularExpression::MalformedNamedGroup);
            }
            self.group_of(GroupKind::Plain, options)?;
        } else if !self.skip_past(b')') {
            return Err(MalformedRegularExpression::UnmatchedOpeningParenthesis);
        }
        Ok(Atom::Repeatable(Item::Unsupported))
    }
}

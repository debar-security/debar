use debar_image::{ExpressionTree, WrittenForm};

use crate::regular_expression_items::{Call, Group, GroupKind, Item, ReferenceTarget};
use crate::regular_expression_numbers::{LARGEST_GROUP_NUMBER, number_at_the_start};
use crate::regular_expression_options::Options;
use crate::regular_expression_reader::{Atom, GroupNumbers, OpenGroup, Reader};
use crate::regular_expression_syntax::{MalformedRegularExpression, UnsupportedConstruct};

const LARGEST_CALLOUT: u32 = 255;
const MOST_NAMES: usize = 10_000;
const LONGEST_MARK: usize = 255;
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
            _ if options.plain_groups_unnumbered => {
                return self.group_of(GroupKind::Plain, *options);
            }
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
        let looks = usize::from(kind.is_a_lookaround());
        self.lookarounds_open = self.lookarounds_open.saturating_add(looks);
        let branches = self.within_parentheses(|reader| {
            let mut scoped = options;
            reader.branches(&mut scoped, numbers)
        })?;
        self.lookarounds_open = self.lookarounds_open.saturating_sub(looks);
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
        self.open_groups.push(OpenGroup {
            number: group,
            is_the_first_of_its_number: group > self.highest_group_opened,
        });
        self.highest_group_opened = self.highest_group_opened.max(group);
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

    pub(crate) fn call(&mut self, target: ReferenceTarget<'p>) -> Atom<'p> {
        self.refer_to(target);
        let called = match target {
            ReferenceTarget::Number(group) => Some(group),
            ReferenceTarget::Name(name) => self.names.groups_named(name).first().copied(),
        };
        let within_its_group = self
            .open_groups
            .iter()
            .any(|open| open.is_the_first_of_its_number && called == Some(open.number));
        Atom::Repeatable(Item::Call(Call {
            target,
            within_its_group,
        }))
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
        self.group_of(GroupKind::Lookahead { negated: false }, options)?;
        Ok(Atom::Repeatable(Item::Unsupported))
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
                plain_groups_unnumbered: false,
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
                b'n' => named.plain_groups_unnumbered = true,
                b'U' => named.ungreedy = true,
                b'J' => named.names_may_repeat = true,
                b'r' => {}
                b'x' => {
                    named.extended = true;
                    if self.take(b"x") {
                        named.extended_in_classes = true;
                    }
                }
                b'a' => match self.peek() {
                    Some(b'D') => {
                        self.advance(1);
                        named.ascii_digits = true;
                    }
                    Some(b'T') => {
                        self.advance(1);
                        named.ascii_posix_digits = true;
                    }
                    Some(b'P') => {
                        self.advance(1);
                        named.ascii_posix_classes = true;
                        named.ascii_posix_digits = true;
                    }
                    Some(b'S') => {
                        self.advance(1);
                        named.ascii_spaces = true;
                    }
                    Some(b'W') => {
                        self.advance(1);
                        named.ascii_words = true;
                    }
                    _ => {
                        named.ascii_digits = true;
                        named.ascii_posix_classes = true;
                        named.ascii_posix_digits = true;
                        named.ascii_spaces = true;
                        named.ascii_words = true;
                    }
                },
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
        let first = self.peek_at(1);
        if matches!(first, None | Some(b')')) {
            return Err(MalformedRegularExpression::NothingToRepeat);
        }
        self.advance(1);
        let word = self.word();
        if !first.is_some_and(|byte| byte.is_ascii_lowercase()) {
            return self.verb(word);
        }
        if self.next() != Some(b':') {
            return Err(MalformedRegularExpression::UnknownVerb);
        }
        let kind = match word {
            b"pla" | b"positive_lookahead" => GroupKind::Lookahead { negated: false },
            b"nla" | b"negative_lookahead" => GroupKind::Lookahead { negated: true },
            b"plb" | b"positive_lookbehind" => GroupKind::Lookbehind { negated: false },
            b"nlb" | b"negative_lookbehind" => GroupKind::Lookbehind { negated: true },
            b"atomic" => GroupKind::Atomic,
            b"asr" | b"atomic_script_run" => GroupKind::AtomicScriptRun,
            b"sr" | b"script_run" => GroupKind::ScriptRun,
            b"napla"
            | b"non_atomic_positive_lookahead"
            | b"naplb"
            | b"non_atomic_positive_lookbehind" => {
                return self.non_atomic_assertion(options);
            }
            b"scs" | b"scan_substring" => return self.scan_of_captures(options),
            _ => return Err(MalformedRegularExpression::UnknownVerb),
        };
        self.group_of(kind, options)
    }

    fn scan_of_captures(
        &mut self,
        options: Options,
    ) -> Result<Atom<'p>, MalformedRegularExpression> {
        let malformed = MalformedRegularExpression::ReferenceToNoGroup;
        if self.next() != Some(b'(') {
            return Err(malformed);
        }
        loop {
            let target = match self.signed_number(LARGEST_GROUP_NUMBER)? {
                Some(0) => return Err(malformed),
                Some(number) => ReferenceTarget::Number(number),
                None => ReferenceTarget::Name(match self.next() {
                    Some(b'<') => self.name_ending_with(b'>')?,
                    Some(b'\'') => self.name_ending_with(b'\'')?,
                    _ => return Err(malformed),
                }),
            };
            self.refer_to(target);
            match self.next() {
                Some(b')') => break,
                Some(b',') => {}
                _ => return Err(malformed),
            }
        }
        self.group_of(GroupKind::Lookahead { negated: false }, options)?;
        self.note(UnsupportedConstruct::ScanOfCapturedText);
        Ok(Atom::Repeatable(Item::Unsupported))
    }

    fn verb(&mut self, word: &[u8]) -> Result<Atom<'p>, MalformedRegularExpression> {
        let unknown = MalformedRegularExpression::UnknownVerb;
        let has_argument = match self.next() {
            Some(b')') => false,
            Some(b':') => {
                let length = self
                    .rest()
                    .iter()
                    .position(|byte| *byte == b')')
                    .filter(|length| *length <= LONGEST_MARK)
                    .ok_or(unknown)?;
                self.advance(length.saturating_add(1));
                length > 0
            }
            _ => return Err(unknown),
        };
        match word {
            b"" | b"MARK" if has_argument => Ok(Atom::Fixed(Item::ZeroWidth(
                ExpressionTree::Empty.written_as(WrittenForm::Verb),
            ))),
            b"F" | b"FAIL" => Ok(Atom::Fixed(Item::NeverMatches)),
            b"ACCEPT" => {
                self.note(UnsupportedConstruct::ControlVerb);
                Ok(Atom::Repeatable(Item::Unsupported))
            }
            b"COMMIT" | b"PRUNE" | b"SKIP" | b"THEN" => {
                self.note(UnsupportedConstruct::ControlVerb);
                Ok(Atom::Fixed(Item::Unsupported))
            }
            _ => Err(unknown),
        }
    }
}

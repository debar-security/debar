use debar_image::Greed;

use crate::regular_expression_classes::ByteClass;
use crate::regular_expression_items::{
    Branch, GroupNames, Item, Quantified, ReadExpression, ReferenceTarget,
};
use crate::regular_expression_numbers::{counted_repetition, number_at_the_start};
use crate::regular_expression_options::Options;
use crate::regular_expression_settings::Settings;
use crate::regular_expression_syntax::{MalformedRegularExpression, UnsupportedConstruct};
use crate::regular_expression_zero_width::ZeroWidth;

pub const DEEPEST_NESTING: usize = 250;
const LONGEST_NAME: usize = 128;
const NEXT_LINE: u8 = 0x85;

pub struct Reader<'p> {
    pub(crate) pattern: &'p [u8],
    pub(crate) at: usize,
    pub(crate) quoting: bool,
    pub(crate) settings: Settings,
    pub(crate) groups: u32,
    pub(crate) open_groups: Vec<OpenGroup>,
    pub(crate) highest_group_opened: u32,
    pub(crate) names: GroupNames<'p>,
    pub(crate) groups_share_numbers: bool,
    pub(crate) lookarounds_open: usize,
    pub(crate) unsupported: Option<UnsupportedConstruct>,
    nesting: usize,
    highest_group_referred_to: u32,
    names_referred_to: Vec<NameReferredTo<'p>>,
}

#[derive(Clone, Copy)]
pub(crate) struct OpenGroup {
    pub(crate) number: u32,
    pub(crate) is_the_first_of_its_number: bool,
}

struct NameReferredTo<'p> {
    name: &'p [u8],
    or_else_group: Option<u32>,
}

pub(crate) enum Atom<'p> {
    Nothing,
    Fixed(Item<'p>),
    Repeatable(Item<'p>),
    FixedThenRepeatable(Item<'p>, Item<'p>),
}

pub(crate) enum GroupNumbers {
    GoOn,
    RestartInEachBranch,
}

impl<'p> Reader<'p> {
    #[must_use]
    pub fn new(pattern: &'p [u8], at: usize, settings: Settings) -> Self {
        Self {
            pattern,
            at,
            quoting: false,
            settings,
            groups: 0,
            open_groups: Vec::new(),
            highest_group_opened: 0,
            names: GroupNames::default(),
            groups_share_numbers: false,
            lookarounds_open: 0,
            unsupported: None,
            nesting: 0,
            highest_group_referred_to: 0,
            names_referred_to: Vec::new(),
        }
    }

    pub fn read(
        mut self,
        options: Options,
    ) -> Result<(ReadExpression<'p>, Option<UnsupportedConstruct>), MalformedRegularExpression>
    {
        let mut options = options;
        let branches = self.branches(&mut options, &GroupNumbers::GoOn)?;
        if self.peek().is_some() {
            return Err(MalformedRegularExpression::UnmatchedClosingParenthesis);
        }
        self.check_the_groups_referred_to()?;
        Ok((
            ReadExpression {
                branches,
                groups: self.groups,
                names: self.names,
                groups_share_numbers: self.groups_share_numbers,
            },
            self.unsupported,
        ))
    }

    fn check_the_groups_referred_to(&self) -> Result<(), MalformedRegularExpression> {
        if self.highest_group_referred_to > self.groups {
            return Err(MalformedRegularExpression::ReferenceToNoGroup);
        }
        let all_are_groups = self.names_referred_to.iter().all(|referred| {
            !self.names.groups_named(referred.name).is_empty()
                || referred
                    .or_else_group
                    .is_some_and(|group| group <= self.groups)
        });
        if !all_are_groups {
            return Err(MalformedRegularExpression::UnknownGroupName);
        }
        Ok(())
    }

    pub(crate) fn refer_to(&mut self, target: ReferenceTarget<'p>) {
        match target {
            ReferenceTarget::Number(group) => {
                self.highest_group_referred_to = self.highest_group_referred_to.max(group);
            }
            ReferenceTarget::Name(name) => self.refer_to_name(name, None),
        }
    }

    pub(crate) fn refer_to_name(&mut self, name: &'p [u8], or_else_group: Option<u32>) {
        self.names_referred_to.push(NameReferredTo {
            name,
            or_else_group,
        });
    }

    pub(crate) fn peek(&self) -> Option<u8> {
        self.pattern.get(self.at).copied()
    }

    pub(crate) fn peek_at(&self, distance: usize) -> Option<u8> {
        self.pattern.get(self.at.saturating_add(distance)).copied()
    }

    pub(crate) fn rest(&self) -> &'p [u8] {
        self.pattern.get(self.at..).unwrap_or_default()
    }

    pub(crate) fn advance(&mut self, count: usize) {
        self.at = self.at.saturating_add(count).min(self.pattern.len());
    }

    pub(crate) const fn step_back(&mut self) {
        self.at = self.at.saturating_sub(1);
    }

    pub(crate) fn next(&mut self) -> Option<u8> {
        let byte = self.peek()?;
        self.advance(1);
        Some(byte)
    }

    pub(crate) fn take(&mut self, text: &[u8]) -> bool {
        let taken = self.rest().starts_with(text);
        if taken {
            self.advance(text.len());
        }
        taken
    }

    pub(crate) fn skip_past(&mut self, closing: u8) -> bool {
        while let Some(byte) = self.next() {
            if byte == closing {
                return true;
            }
        }
        false
    }

    pub(crate) fn note(&mut self, construct: UnsupportedConstruct) {
        self.unsupported.get_or_insert(construct);
    }

    pub(crate) fn skip_what_means_nothing(
        &mut self,
        options: Options,
    ) -> Result<(), MalformedRegularExpression> {
        loop {
            if self.quoting {
                if self.take(b"\\E") {
                    self.quoting = false;
                    continue;
                }
                return Ok(());
            }
            if self.take(b"\\E") {
                continue;
            }
            if self.take(b"\\Q") {
                self.quoting = true;
                continue;
            }
            if self.take(b"(?#") {
                if !self.skip_past(b')') {
                    return Err(MalformedRegularExpression::UnclosedComment);
                }
                continue;
            }
            match self.peek() {
                Some(byte)
                    if options.extended && matches!(byte, b' ' | b'\t'..=b'\r' | NEXT_LINE) =>
                {
                    self.advance(1);
                }
                Some(b'#') if options.extended => {
                    self.skip_past(self.settings.newline);
                }
                _ => return Ok(()),
            }
        }
    }

    pub(crate) fn within_parentheses<T>(
        &mut self,
        read: impl FnOnce(&mut Self) -> Result<T, MalformedRegularExpression>,
    ) -> Result<T, MalformedRegularExpression> {
        if self.nesting >= DEEPEST_NESTING {
            return Err(MalformedRegularExpression::TooDeep);
        }
        self.nesting = self.nesting.saturating_add(1);
        let content = read(self)?;
        self.nesting = self.nesting.saturating_sub(1);
        if self.next() != Some(b')') {
            return Err(MalformedRegularExpression::UnmatchedOpeningParenthesis);
        }
        Ok(content)
    }

    pub(crate) fn branches(
        &mut self,
        options: &mut Options,
        numbers: &GroupNumbers,
    ) -> Result<Vec<Branch<'p>>, MalformedRegularExpression> {
        let first = self.groups;
        let mut highest = first;
        let mut branches = Vec::new();
        loop {
            branches.push(self.branch(options)?);
            if self.peek() != Some(b'|') {
                break;
            }
            self.advance(1);
            match numbers {
                GroupNumbers::GoOn => {}
                GroupNumbers::RestartInEachBranch => {
                    highest = highest.max(self.groups);
                    self.groups = first;
                }
            }
        }
        self.groups = highest.max(self.groups);
        Ok(branches)
    }

    fn branch(&mut self, options: &mut Options) -> Result<Branch<'p>, MalformedRegularExpression> {
        let mut items = Vec::new();
        loop {
            self.skip_what_means_nothing(*options)?;
            let Some(byte) = self.peek() else { break };
            if self.quoting {
                self.advance(1);
                let item = Item::Byte(self.settings.folded(byte, *options));
                items.push(self.quantified(item, *options)?);
                continue;
            }
            if matches!(byte, b'|' | b')') {
                break;
            }
            match self.atom(options)? {
                Atom::Nothing => {}
                Atom::Fixed(item) => items.push(item),
                Atom::Repeatable(item) => items.push(self.quantified(item, *options)?),
                Atom::FixedThenRepeatable(fixed, repeatable) => {
                    items.push(fixed);
                    items.push(self.quantified(repeatable, *options)?);
                }
            }
        }
        Ok(items)
    }

    fn quantified(
        &mut self,
        item: Item<'p>,
        options: Options,
    ) -> Result<Item<'p>, MalformedRegularExpression> {
        self.skip_what_means_nothing(options)?;
        if self.quoting {
            return Ok(item);
        }
        let (min, max, length) = match self.peek() {
            Some(b'*') => (0, None, 1),
            Some(b'+') => (1, None, 1),
            Some(b'?') => (0, Some(1), 1),
            Some(b'{') => match counted_repetition(self.rest())? {
                Some(counted) => (counted.min, counted.max, counted.length),
                None => return Ok(item),
            },
            _ => return Ok(item),
        };
        self.advance(length);
        self.skip_what_means_nothing(options)?;
        let modifier = self.peek().filter(|_| !self.quoting);
        let is_lazy = options.ungreedy != (modifier == Some(b'?'));
        let greed = match modifier {
            Some(b'+') => Greed::Possessive,
            _ if is_lazy => Greed::Lazy,
            _ => Greed::Greedy,
        };
        if matches!(modifier, Some(b'+' | b'?')) {
            self.advance(1);
        }
        Ok(Item::Quantified(Box::new(Quantified {
            item,
            min,
            max,
            greed,
        })))
    }

    pub(crate) fn zero_width(&self, options: Options) -> ZeroWidth {
        ZeroWidth {
            newline: self.settings.newline,
            multiline: options.multiline,
            dollar_end_only: self.settings.dollar_end_only,
            words: self.settings.words(options),
        }
    }

    fn atom(&mut self, options: &mut Options) -> Result<Atom<'p>, MalformedRegularExpression> {
        let Some(byte) = self.peek() else {
            return Ok(Atom::Nothing);
        };
        if byte == b'{' && counted_repetition(self.rest())?.is_some() {
            return Err(MalformedRegularExpression::NothingToRepeat);
        }
        self.advance(1);
        let not_the_newline = ByteClass::of([self.settings.newline]).complement();
        Ok(match byte {
            b'(' => self.group(options)?,
            b'[' => self.class_or_word_edge(*options)?,
            b'.' if options.dot_all => {
                Atom::Repeatable(Item::Byte(ByteClass::default().complement()))
            }
            b'.' => Atom::Repeatable(Item::Byte(not_the_newline)),
            b'^' => Atom::Fixed(Item::ZeroWidth(self.zero_width(*options).start_of_line())),
            b'$' => Atom::Fixed(Item::ZeroWidth(self.zero_width(*options).end_of_line())),
            b'\\' => self.escape(*options)?,
            b'*' | b'+' | b'?' => return Err(MalformedRegularExpression::NothingToRepeat),
            literal => Atom::Repeatable(Item::Byte(self.settings.folded(literal, *options))),
        })
    }

    pub(crate) fn signed_number(
        &mut self,
        largest: u32,
    ) -> Result<Option<u32>, MalformedRegularExpression> {
        let sign = self.peek().filter(|byte| matches!(byte, b'+' | b'-'));
        let digits = self
            .rest()
            .get(usize::from(sign.is_some())..)
            .unwrap_or_default();
        if !digits.first().is_some_and(u8::is_ascii_digit) {
            return Ok(None);
        }
        let largest = if sign == Some(b'+') {
            largest.saturating_sub(self.groups)
        } else {
            largest
        };
        let (value, length) = number_at_the_start(digits, largest);
        let value = value.ok_or(MalformedRegularExpression::ReferenceToNoGroup)?;
        self.advance(length.saturating_add(usize::from(sign.is_some())));
        let number = match sign {
            None => Some(value),
            Some(_) if value == 0 => None,
            Some(b'+') => self.groups.checked_add(value),
            Some(_) => self
                .groups
                .checked_add(1)
                .and_then(|next| next.checked_sub(value))
                .filter(|group| *group > 0),
        };
        number
            .map(Some)
            .ok_or(MalformedRegularExpression::ReferenceToNoGroup)
    }

    pub(crate) fn word(&mut self) -> &'p [u8] {
        let length = self
            .rest()
            .iter()
            .take_while(|byte| byte.is_ascii_alphanumeric() || **byte == b'_')
            .count();
        let word = self.rest().get(..length).unwrap_or_default();
        self.advance(length);
        word
    }

    pub(crate) fn skip_blanks(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t')) {
            self.advance(1);
        }
    }

    pub(crate) fn name_ending_with(
        &mut self,
        terminator: u8,
    ) -> Result<&'p [u8], MalformedRegularExpression> {
        let braced = terminator == b'}';
        if braced {
            self.skip_blanks();
        }
        let name = self.word();
        if braced {
            self.skip_blanks();
        }
        if name.is_empty()
            || name.len() > LONGEST_NAME
            || name.first().is_some_and(u8::is_ascii_digit)
            || self.next() != Some(terminator)
        {
            return Err(MalformedRegularExpression::MalformedGroupName);
        }
        Ok(name)
    }
}

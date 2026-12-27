use std::cell::{OnceCell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

use debar_image::{
    AutomatonMalformed, Image, ImageError, RecordedUrlPattern, SectionKind, TopLevelDomains,
    UrlList, UrlVerdict, automaton_in_place, compile_text_for_one_search,
};
use debar_platform::input::InputError;
use regex_automata::Input;
use regex_automata::dfa::Automaton;
use regex_automata::hybrid::dfa::DFA;
use zerocopy::IntoBytes;

use crate::address_ending::{AddressEnding, charge_compiling, charge_room_for};
use crate::expression_search::{ExpressionSearchFailure, HeldSubject, matches_lazily_again};
use crate::link_addresses::{
    AddressIs, Host, NULL_BYTE_MARK, ReadAs, SchemesTaken, ShownAddress, host_of, opened_address,
    read_as_an_address, registered_domain, shown_address,
};
use crate::link_digests::CanonicalAddress;
use crate::measured_cache::MeasuredCache;
use crate::plug_in_matching::aligned_copy;
use crate::searched_work::SearchedWork;
use crate::work_meter::{SetupWork, WorkMeter};

const SECURE_SCHEME: &[u8] = b"https:";
const SHORTEST_ADDRESSES_LOOKED_UP: usize = 3;
const DIGEST_BYTES: usize = 32;
const DIGEST_BLOCK_BYTES: u64 = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkFoundIn {
    AnAnchor,
    APicture,
    AnotherElement,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Link {
    pub goes_to: Rc<[u8]>,
    pub shows: Rc<[u8]>,
    pub found_in: LinkFoundIn,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkFinding {
    BlockedAddress,
    SuspectedPhishingAddress,
    SuspectedMalwareAddress,
    ShownAsAMonitoredDomain,
    ShownAsSecure,
    HoldsANullByte,
}

#[derive(Debug)]
pub enum LinkCheckError {
    Image(ImageError),
    Input(InputError),
}

impl From<ImageError> for LinkCheckError {
    fn from(error: ImageError) -> Self {
        Self::Image(error)
    }
}

impl From<InputError> for LinkCheckError {
    fn from(error: InputError) -> Self {
        Self::Input(error)
    }
}

impl From<AutomatonMalformed> for LinkCheckError {
    fn from(_: AutomatonMalformed) -> Self {
        Self::Image(ImageError::CarriedSectionMalformed(SectionKind::UrlRules))
    }
}

impl From<ExpressionSearchFailure> for LinkCheckError {
    fn from(failure: ExpressionSearchFailure) -> Self {
        match failure {
            ExpressionSearchFailure::Unsearchable => AutomatonMalformed.into(),
            ExpressionSearchFailure::Input(error) => Self::Input(error),
        }
    }
}

#[derive(Default)]
struct AddressList<'m> {
    fixed: BTreeSet<&'m [u8]>,
    longest_fixed: usize,
    fixed_for_both_addresses: bool,
    expressions: Vec<AddressExpression<'m>>,
}

struct AddressExpression<'m> {
    text: &'m str,
    states: u32,
    automaton: Option<&'m [u8]>,
    compiled: OnceCell<CompiledText>,
    ending: Option<AddressEnding<'m>>,
}

struct CompiledText {
    expression: DFA,
    cache: RefCell<MeasuredCache>,
}

impl CompiledText {
    fn of(text: &str, states: u32, meter: &WorkMeter) -> Result<Self, LinkCheckError> {
        charge_compiling(text, states, meter)?;
        let expression = compile_text_for_one_search(text)?;
        charge_room_for(states, meter)?;
        let cache = RefCell::new(MeasuredCache::that_goes_on(&expression));
        Ok(Self { expression, cache })
    }

    fn matches(&self, looked_up: &[u8], meter: &WorkMeter) -> Result<bool, LinkCheckError> {
        Ok(matches_lazily_again(
            &self.expression,
            &mut self.cache.borrow_mut(),
            &mut HeldSubject(looked_up),
            &SearchedWork::charging(meter),
        )?)
    }
}

pub struct LinkRules<'i, 'm> {
    image: &'i Image<'m>,
    domains: Option<TopLevelDomains<'m>>,
    monitored: AddressList<'m>,
    allowed: AddressList<'m>,
    digests: BTreeMap<&'m [u8], UrlVerdict>,
}

struct WorkOnALink<'w> {
    meter: &'w WorkMeter,
    bytes_cleaned: u64,
    expressions_tried: u64,
    bytes_searched: u64,
    bytes_digested: u64,
}

impl<'w> WorkOnALink<'w> {
    const fn charged_to(meter: &'w WorkMeter) -> Self {
        Self {
            meter,
            bytes_cleaned: 0,
            expressions_tried: 0,
            bytes_searched: 0,
            bytes_digested: 0,
        }
    }

    fn searched(&mut self, bytes: usize) {
        self.bytes_searched = self
            .bytes_searched
            .saturating_add(u64::try_from(bytes).unwrap_or(u64::MAX));
    }

    fn cleaned(&mut self, bytes: usize) {
        self.bytes_cleaned = self
            .bytes_cleaned
            .saturating_add(u64::try_from(bytes).unwrap_or(u64::MAX));
    }
}

impl<'i, 'm> LinkRules<'i, 'm> {
    pub fn of(image: &'i Image<'m>, meter: &WorkMeter) -> Result<Self, LinkCheckError> {
        let malformed = |_| ImageError::CarriedSectionMalformed(SectionKind::UrlRules);
        let mut rules = Self {
            image,
            domains: image.top_level_domains()?,
            monitored: AddressList::default(),
            allowed: AddressList::default(),
            digests: BTreeMap::new(),
        };
        let Some(listed) = image.url_rules()? else {
            return Ok(rules);
        };
        meter.charge_setup_within_the_budget(SetupWork::LinkRulesRead {
            rules: u64::from(listed.count()),
        })?;
        for rule in listed.rules() {
            let rule = rule.map_err(malformed)?;
            if rule.never_matches {
                continue;
            }
            let list = match rule.list {
                UrlList::Monitored => &mut rules.monitored,
                UrlList::Allowed => &mut rules.allowed,
            };
            match rule.pattern {
                RecordedUrlPattern::Host(host) => {
                    list.longest_fixed = list.longest_fixed.max(host.len());
                    list.fixed_for_both_addresses |= host.contains(&b':');
                    list.fixed.insert(host);
                }
                RecordedUrlPattern::Expression {
                    engine_text,
                    states,
                    automaton,
                    ending,
                    ..
                } => list.expressions.push(AddressExpression {
                    text: engine_text,
                    states,
                    automaton,
                    compiled: OnceCell::new(),
                    ending: ending.map(|ending| AddressEnding::new(ending.text, ending.states)),
                }),
                RecordedUrlPattern::Digest { digest, verdict } if digest.len() == DIGEST_BYTES => {
                    let kept = rules.digests.entry(digest).or_insert(verdict);
                    if *kept != UrlVerdict::Allowed {
                        *kept = verdict;
                    }
                }
                RecordedUrlPattern::Digest { .. } | RecordedUrlPattern::DigestPrefix { .. } => {}
            }
        }
        Ok(rules)
    }

    pub fn finding_in(
        &self,
        link: &Link,
        meter: &WorkMeter,
    ) -> Result<Option<LinkFinding>, LinkCheckError> {
        let mut work = WorkOnALink::charged_to(meter);
        work.cleaned(link.goes_to.len());
        work.cleaned(link.shows.len());
        let found = self.judged(link, &mut work);
        meter.charge_setup_within_the_budget(SetupWork::LinkChecked {
            bytes_cleaned: work.bytes_cleaned,
            expressions_tried: work.expressions_tried,
            bytes_searched: work.bytes_searched,
            bytes_digested: work.bytes_digested,
        })?;
        found
    }

    fn judged(
        &self,
        link: &Link,
        work: &mut WorkOnALink<'_>,
    ) -> Result<Option<LinkFinding>, LinkCheckError> {
        let goes_to: &[u8] = &link.goes_to;
        work.cleaned(goes_to.len());
        if read_as_an_address(goes_to, SchemesTaken::OnlyKnown, self.domains) == ReadAs::NoAddress {
            return Ok(None);
        }
        if !self.digests.is_empty() {
            let Some(address) = CanonicalAddress::of(goes_to, &mut work.bytes_cleaned) else {
                return Ok(None);
            };
            if let Some(found) = self.listed_by_its_digest(&address, work) {
                return Ok(Some(found));
            }
        }
        if link.shows.is_empty() || link.goes_to == link.shows {
            return Ok(None);
        }
        let mut shown = shown_address(&link.shows, &mut work.bytes_cleaned);
        match read_as_an_address(&shown.text, SchemesTaken::Any, self.domains) {
            ReadAs::NoAddress => Ok(None),
            ReadAs::Address { length } => {
                let whole = shown.text.clone();
                shown.text.truncate(length);
                self.disguise_of(link, &whole, &shown, work)
            }
        }
    }

    fn listed_by_its_digest(
        &self,
        address: &CanonicalAddress,
        work: &mut WorkOnALink<'_>,
    ) -> Option<LinkFinding> {
        for (digest, bytes) in address.listed_forms() {
            work.bytes_digested = work
                .bytes_digested
                .saturating_add(bytes)
                .saturating_add(DIGEST_BLOCK_BYTES);
            match self.digests.get(digest.as_slice()) {
                None | Some(UrlVerdict::Allowed) => {}
                Some(UrlVerdict::Blocked) => return Some(LinkFinding::BlockedAddress),
                Some(UrlVerdict::SuspectedPhishing) => {
                    return Some(LinkFinding::SuspectedPhishingAddress);
                }
                Some(UrlVerdict::SuspectedMalware) => {
                    return Some(LinkFinding::SuspectedMalwareAddress);
                }
            }
        }
        None
    }

    fn disguise_of(
        &self,
        link: &Link,
        all_shown: &[u8],
        shown: &ShownAddress,
        work: &mut WorkOnALink<'_>,
    ) -> Result<Option<LinkFinding>, LinkCheckError> {
        work.cleaned(shown.text.len());
        let Some(shown_host) = host_of(&shown.text, AddressIs::Shown) else {
            return Ok(None);
        };
        let shown_as = self.monitored_host(shown, &shown_host, work)?;
        if shown_as.is_none() && !self.monitored.may_hold_one_shown_as(&shown.text, work) {
            return Ok(None);
        }
        let opened = opened_address(&link.goes_to, &mut work.bytes_cleaned);
        work.cleaned(opened.len());
        let Some(opened_host) = host_of(&opened, AddressIs::WhereALinkGoes) else {
            return Ok(None);
        };
        if opened == all_shown || opened == shown.text {
            return Ok(None);
        }
        let both = looked_up_together(
            opened.strip_prefix(b".").unwrap_or(&opened),
            shown.text.strip_prefix(b".").unwrap_or(&shown.text),
        );
        let goes_to = with_a_dot(&opened_host.name);
        let finding = match shown_as {
            Some(shown_as) => disguise_as(link.found_in, &opened, &shown.text)
                .or_else(|| self.domains_differ(&goes_to, &shown_as)),
            None if link.found_in != LinkFoundIn::APicture
                && self.monitored.holds(self.image, &both, work)? =>
            {
                self.domains_differ(&goes_to, &with_a_dot(&shown_host.name))
            }
            None => None,
        };
        if finding.is_none()
            || self.allowed.holds(self.image, &both, work)?
            || self.allowed.holds(
                self.image,
                &looked_up_together(&opened_host.name, &shown_host.name),
                work,
            )?
        {
            return Ok(None);
        }
        Ok(finding)
    }

    fn domains_differ(&self, opened: &[u8], shown: &[u8]) -> Option<LinkFinding> {
        (registered_domain(opened, self.domains) != registered_domain(shown, self.domains))
            .then_some(LinkFinding::ShownAsAMonitoredDomain)
    }

    fn monitored_host(
        &self,
        shown: &ShownAddress,
        host: &Host,
        work: &mut WorkOnALink<'_>,
    ) -> Result<Option<Vec<u8>>, LinkCheckError> {
        let name = host.name.as_slice();
        let mut looked_up = name.to_vec();
        looked_up.push(b'/');
        if looked_up.len() < SHORTEST_ADDRESSES_LOOKED_UP {
            return Ok(None);
        }
        let displayed = DisplayedText::of(shown, host);
        work.cleaned(shown.before_its_spaces_went.len());
        if matches!(
            displayed.byte_before(looked_up.len().saturating_add(1)),
            b' ' | 0 | b'/' | b'?'
        ) {
            for start in 0..name.len() {
                let suffix = looked_up.get(start..).unwrap_or_default();
                let at_a_word = start == 0 || matches!(displayed.byte_before(start), b'.' | b' ');
                if !at_a_word || suffix.len() > self.monitored.longest_fixed {
                    continue;
                }
                work.searched(suffix.len());
                if self.monitored.fixed.contains(suffix) {
                    return Ok(Some(named_from(name, start)));
                }
            }
        }
        let listed = self
            .monitored
            .expression_matches(self.image, &looked_up, work)?;
        Ok(listed.then(|| with_a_dot(&host.name)))
    }
}

fn disguise_as(found_in: LinkFoundIn, opened: &[u8], shown: &[u8]) -> Option<LinkFinding> {
    if opened.contains(&NULL_BYTE_MARK) {
        return Some(LinkFinding::HoldsANullByte);
    }
    (found_in == LinkFoundIn::AnAnchor
        && shown.starts_with(SECURE_SCHEME)
        && !opened.starts_with(SECURE_SCHEME))
    .then_some(LinkFinding::ShownAsSecure)
}

fn named_from(name: &[u8], start: usize) -> Vec<u8> {
    let (before, listed) = name.split_at_checked(start).unwrap_or((name, &[]));
    if before.is_empty() || before.ends_with(b".") {
        return with_a_dot(name);
    }
    [before, b".", listed].concat()
}

fn with_a_dot(host: &[u8]) -> Vec<u8> {
    [b".", host].concat()
}

fn looked_up_together(opened: &[u8], shown: &[u8]) -> Vec<u8> {
    [opened, b":", shown, b"/"].concat()
}

impl AddressList<'_> {
    fn may_hold_one_shown_as(&self, shown: &[u8], work: &mut WorkOnALink<'_>) -> bool {
        !self.expressions.is_empty()
            || self.fixed_for_both_addresses
            || self.fixed_ends(&looked_up_together(b"", shown), work)
    }

    fn holds(
        &self,
        image: &Image<'_>,
        looked_up: &[u8],
        work: &mut WorkOnALink<'_>,
    ) -> Result<bool, LinkCheckError> {
        if looked_up.len() < SHORTEST_ADDRESSES_LOOKED_UP {
            return Ok(false);
        }
        Ok(self.fixed_ends(looked_up, work) || self.expression_matches(image, looked_up, work)?)
    }

    fn fixed_ends(&self, looked_up: &[u8], work: &mut WorkOnALink<'_>) -> bool {
        work.cleaned(looked_up.len());
        let starts = looked_up
            .iter()
            .enumerate()
            .filter(|(_, byte)| matches!(byte, b'.' | b' '))
            .map(|(at, _)| at.saturating_add(1));
        for start in std::iter::once(0).chain(starts) {
            let suffix = looked_up.get(start..).unwrap_or_default();
            if suffix.len() > self.longest_fixed {
                continue;
            }
            work.searched(suffix.len());
            if self.fixed.contains(suffix) {
                return true;
            }
        }
        false
    }

    fn expression_matches(
        &self,
        image: &Image<'_>,
        looked_up: &[u8],
        work: &mut WorkOnALink<'_>,
    ) -> Result<bool, LinkCheckError> {
        for expression in &self.expressions {
            if !expression.matches(image, looked_up, work)? {
                continue;
            }
            let ending_is_there = match &expression.ending {
                None => true,
                Some(ending) => ending.is_held_by(looked_up, work.meter)?,
            };
            if ending_is_there {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

impl AddressExpression<'_> {
    fn matches(
        &self,
        image: &Image<'_>,
        looked_up: &[u8],
        work: &mut WorkOnALink<'_>,
    ) -> Result<bool, LinkCheckError> {
        work.expressions_tried = work.expressions_tried.saturating_add(1);
        let Some(bytes) = self.automaton else {
            let compiled = if let Some(compiled) = self.compiled.get() {
                compiled
            } else {
                let compiled = CompiledText::of(self.text, self.states, work.meter)?;
                self.compiled.get_or_init(|| compiled)
            };
            return compiled.matches(looked_up, work.meter);
        };
        work.searched(looked_up.len());
        let input = Input::new(looked_up).earliest(true);
        let found = if let Ok(automaton) = image.validated_automaton(bytes) {
            automaton.try_search_fwd(&input)
        } else {
            let copy = aligned_copy(bytes);
            automaton_in_place(copy.as_bytes())?.try_search_fwd(&input)
        };
        found
            .map(|found| found.is_some())
            .map_err(|_| AutomatonMalformed.into())
    }
}

struct DisplayedText {
    bytes: Vec<u8>,
    after_each_byte_counted: Vec<usize>,
}

impl DisplayedText {
    fn of(shown: &ShownAddress, host: &Host) -> Self {
        let mut bytes = shown.before_its_spaces_went.clone();
        bytes.push(0);
        let host_end = host.start.saturating_add(host.name.len());
        if let Some(end) = bytes.get_mut(host_end) {
            *end = 0;
        }
        let past_spaces = |from: usize| {
            let spaces = bytes.get(from..).unwrap_or_default();
            from.saturating_add(spaces.iter().take_while(|byte| **byte == b' ').count())
        };
        let is_over = |at: usize| bytes.get(at).is_none_or(|byte| *byte == 0);
        let mut at = bytes
            .iter()
            .take_while(|byte| **byte != 0 && !byte.is_ascii_alphanumeric())
            .count();
        let mut after_each_byte_counted = vec![at];
        while !is_over(at) {
            at = past_spaces(at).saturating_add(1);
            after_each_byte_counted.push(at);
        }
        let after_each_byte_counted =
            after_each_byte_counted.split_off(host.start.min(after_each_byte_counted.len()));
        Self {
            bytes,
            after_each_byte_counted,
        }
    }

    fn byte_before(&self, position: usize) -> u8 {
        let Some(at) = self.after_each_byte_counted.get(position) else {
            return 0;
        };
        let spaces = self
            .bytes
            .get(*at..)
            .unwrap_or_default()
            .iter()
            .take_while(|byte| **byte == b' ')
            .count();
        let after = at.saturating_add(spaces);
        self.bytes
            .get(after.saturating_sub(1))
            .copied()
            .unwrap_or(0)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]
mod tests {
    use super::*;

    const LEAST_UNITS_FOR_A_STATE: u64 = 30;

    fn states_of(text: &str) -> u32 {
        let compiled = compile_text_for_one_search(text).unwrap();
        u32::try_from(compiled.get_nfa().states().len()).unwrap()
    }

    #[test]
    fn every_state_an_address_expression_compiles_to_is_charged() {
        let units_to_compile = |text: &str| {
            let meter = WorkMeter::unlimited();
            CompiledText::of(text, states_of(text), &meter).unwrap();
            meter.spent()
        };
        let (fewer, more) = (
            units_to_compile("(abcd){100}"),
            units_to_compile("(abcd){200}"),
        );
        assert!(
            more >= fewer + 4 * 100 * LEAST_UNITS_FOR_A_STATE,
            "{fewer} units, and {more} for 400 states more"
        );
    }

    #[test]
    fn an_address_like_one_looked_up_before_costs_less_to_look_up() {
        let text = format!("[ab]*a[ab]{{12}}bank{}", "[ab]".repeat(8));
        let expression =
            CompiledText::of(&text, states_of(&text), &WorkMeter::unlimited()).unwrap();
        let address = b"abbaabab".repeat(100);
        let looked_up = || {
            let meter = WorkMeter::unlimited();
            assert!(!expression.matches(&address, &meter).unwrap());
            meter.spent()
        };
        let (first, again) = (looked_up(), looked_up());
        assert!(
            2 * again < first,
            "{again} units after {first} units for the same address"
        );
    }
}

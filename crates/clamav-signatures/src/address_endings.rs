use regex_syntax::hir::Hir;

use crate::posix_expression_syntax::{DEEPEST_NESTING, class_after_its_bracket};
use crate::regular_expression_classes::{ByteClass, class_hir};

const MOST_MEMBERS_LOOKED_UP: usize = 16;
const END_OF_TEXT: u8 = b'$';
const CASELESS_PREFIX: &[u8] = b"(?i)";

pub struct LookedUpBy {
    pub ending: Option<Hir>,
    pub is_read_otherwise: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoTextLookedUp {
    NoneIsWritten,
    ParenthesesNestTooDeep,
}

pub fn text_looked_up_by(pattern: &[u8]) -> Result<LookedUpBy, NoTextLookedUp> {
    let mut reader = Reader {
        text: pattern,
        at: 0,
        is_read_otherwise: pattern.starts_with(CASELESS_PREFIX),
        nesting: 0,
    };
    let endings = reader.branches()?.ok_or(NoTextLookedUp::NoneIsWritten)?;
    Ok(LookedUpBy {
        ending: endings.into_one_expression(),
        is_read_otherwise: reader.is_read_otherwise || reader.at < pattern.len(),
    })
}

type Parts = Option<Vec<Hir>>;

enum Link {
    Item(Hir),
    AlsoStartsWith(Hir),
}

struct Joined {
    from_a_later_start: Option<Hir>,
    items: Hir,
}

struct Endings {
    whole: Parts,
    cut: Option<Vec<Link>>,
    parts_read: usize,
    ends_in_a_cut: bool,
}

impl Endings {
    const fn new() -> Self {
        Self {
            whole: Some(Vec::new()),
            cut: None,
            parts_read: 0,
            ends_in_a_cut: false,
        }
    }

    fn cut_here(&mut self) {
        self.whole = None;
        self.cut = Some(vec![Link::AlsoStartsWith(Hir::empty())]);
        self.ends_in_a_cut = true;
    }

    fn append(&mut self, item: Option<Hir>) {
        self.whole = followed_by(self.whole.take(), item.clone());
        self.cut = self.cut.take().zip(item).map(|(mut links, item)| {
            links.push(Link::Item(item));
            links
        });
        self.ends_in_a_cut = false;
    }

    fn append_group(&mut self, group: Self) {
        let started_within = group.cut.and_then(joined_from_a_start);
        self.append(group.whole.map(Hir::concat));
        self.also_cut(started_within);
    }

    fn also_cut(&mut self, ending: Option<Hir>) {
        if let Some(ending) = ending {
            self.cut
                .get_or_insert_default()
                .push(Link::AlsoStartsWith(ending));
        }
    }

    fn into_one_expression(self) -> Option<Hir> {
        either(
            self.whole.map(Hir::concat),
            self.cut.and_then(joined_from_a_start),
        )
    }
}

fn followed_by(parts: Parts, item: Option<Hir>) -> Parts {
    let (mut parts, item) = parts.zip(item)?;
    parts.push(item);
    Some(parts)
}

fn either(one: Option<Hir>, other: Option<Hir>) -> Option<Hir> {
    match (one, other) {
        (Some(one), Some(other)) => Some(Hir::alternation(vec![one, other])),
        (one, other) => one.or(other),
    }
}

fn joined_from_a_start(links: Vec<Link>) -> Option<Hir> {
    joined(links).from_a_later_start
}

fn joined(mut links: Vec<Link>) -> Joined {
    if links.len() > 1 {
        let later = joined(links.split_off(links.len().div_ceil(2)));
        let earlier = joined(links);
        let through_both = earlier
            .from_a_later_start
            .map(|start| Hir::concat(vec![start, later.items.clone()]));
        return Joined {
            from_a_later_start: either(through_both, later.from_a_later_start),
            items: Hir::concat(vec![earlier.items, later.items]),
        };
    }
    match links.pop() {
        Some(Link::Item(item)) => Joined {
            from_a_later_start: None,
            items: item,
        },
        Some(Link::AlsoStartsWith(start)) => Joined {
            from_a_later_start: Some(start),
            items: Hir::empty(),
        },
        None => Joined {
            from_a_later_start: None,
            items: Hir::empty(),
        },
    }
}

struct Reader<'t> {
    text: &'t [u8],
    at: usize,
    is_read_otherwise: bool,
    nesting: usize,
}

impl Reader<'_> {
    fn next(&mut self) -> Option<u8> {
        let byte = self.text.get(self.at).copied()?;
        self.at = self.at.saturating_add(1);
        Some(byte)
    }

    fn branches(&mut self) -> Result<Option<Endings>, NoTextLookedUp> {
        let mut finished = Vec::new();
        let mut current = Endings::new();
        while let Some(byte) = self.next() {
            match byte {
                b')' | END_OF_TEXT => {
                    self.at = self.at.saturating_sub(1);
                    break;
                }
                b'|' => {
                    finished.push(std::mem::replace(&mut current, Endings::new()));
                    continue;
                }
                b'(' => {
                    let Some(group) = self.group()? else {
                        self.is_read_otherwise = true;
                        current = Endings::new();
                        break;
                    };
                    current.append_group(group);
                }
                b'*' | b'?' | b'.' => current.cut_here(),
                b'+' => {
                    self.is_read_otherwise |= current.parts_read > 1 && !current.ends_in_a_cut;
                    let whole = current.whole.take().map(Hir::concat);
                    current.also_cut(whole);
                }
                b'[' => self.class(&mut current),
                b'\\' => {
                    let escaped = self.next();
                    self.is_read_otherwise |= matches!(escaped, Some(b'<' | b'>'));
                    current.append(escaped.map(|byte| Hir::literal([byte])));
                }
                literal => {
                    self.is_read_otherwise |= literal == b'^'
                        || (literal == b'{'
                            && self.text.get(self.at).is_some_and(u8::is_ascii_digit));
                    current.append(Some(Hir::literal([literal])));
                }
            }
            current.parts_read = current.parts_read.saturating_add(1);
        }
        if current.parts_read > 0 {
            finished.push(current);
        }
        Ok(finished.into_iter().reduce(|before, branch| Endings {
            whole: either(before.whole.map(Hir::concat), branch.whole.map(Hir::concat))
                .map(|either| vec![either]),
            cut: either(
                before.cut.and_then(joined_from_a_start),
                branch.cut.and_then(joined_from_a_start),
            )
            .map(|either| vec![Link::AlsoStartsWith(either)]),
            parts_read: before.parts_read.saturating_add(branch.parts_read),
            ends_in_a_cut: false,
        }))
    }

    fn group(&mut self) -> Result<Option<Endings>, NoTextLookedUp> {
        if self.nesting >= DEEPEST_NESTING {
            return Err(NoTextLookedUp::ParenthesesNestTooDeep);
        }
        self.nesting = self.nesting.saturating_add(1);
        let inner = self.branches()?;
        self.nesting = self.nesting.saturating_sub(1);
        if inner.is_some() {
            self.is_read_otherwise |= self.next() != Some(b')');
        }
        Ok(inner)
    }

    fn class(&mut self, current: &mut Endings) {
        let text = self.text.get(self.at..).unwrap_or_default();
        let (members, length) = members_looked_up(text);
        self.at = self.at.saturating_add(length);
        let written = class_after_its_bracket(text);
        self.is_read_otherwise |= written.as_ref().map(|(_, length)| *length) != Some(length);
        match members {
            Some(members) => {
                self.is_read_otherwise |= written.is_none_or(|(class, _)| class != members);
                current.append((members != ByteClass::default()).then(|| class_hir(&members)));
            }
            None => current.cut_here(),
        }
    }
}

fn members_looked_up(text: &[u8]) -> (Option<ByteClass>, usize) {
    let at = |position: usize| text.get(position).copied();
    let negated = at(0) == Some(b'^');
    let mut position = usize::from(negated);
    let mut is_member = [negated; 256];
    let mut flip = |byte: u8| {
        if let Some(member) = is_member.get_mut(usize::from(byte)) {
            *member = !*member;
        }
    };
    let mut before = None;
    while let Some(byte) = at(position) {
        match before.take() {
            Some(low) if byte == b'-' => {
                position = position.saturating_add(1);
                let high = at(position).unwrap_or(low);
                if high == b'[' && at(position.saturating_add(1)) == Some(b'.') {
                    return (None, past_a_named_range_end(text, position));
                }
                for between in low.saturating_add(1)..=high {
                    flip(between);
                }
            }
            _ => {
                flip(byte);
                before = Some(byte);
                position = position.saturating_add(1);
            }
        }
        if at(position) == Some(b']') {
            break;
        }
    }
    let mut members = ByteClass::default();
    let mut count = 0usize;
    for byte in 0..u8::MAX {
        if is_member.get(usize::from(byte)) == Some(&true) {
            members.insert(byte);
            count = count.saturating_add(1);
        }
    }
    (
        (count <= MOST_MEMBERS_LOOKED_UP).then_some(members),
        position.saturating_add(1),
    )
}

fn past_a_named_range_end(text: &[u8], position: usize) -> usize {
    text.iter()
        .enumerate()
        .skip(position)
        .filter(|(_, byte)| **byte == b']')
        .nth(1)
        .map_or(text.len(), |(end, _)| end.saturating_add(1))
}

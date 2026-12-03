use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Holder {
    Ole2,
    Pdf,
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Seen {
    Matched,
    Hashed,
    SectionHashed,
    Alert,
    ScriptFact,
    OtherFact,
    Entry,
    HeldBytesLimit,
    OtherLimit,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sighted {
    pub object: u64,
    pub parent: Option<u64>,
    pub within: Holder,
    pub a_script: bool,
    pub seen: Seen,
}

pub struct HeldBytesLosses {
    pub lost: Vec<usize>,
    pub objects_adding_the_limit: usize,
}

pub fn losses_the_held_bytes_limit_explains(
    held: &[Sighted],
    none_held: &[Sighted],
    seen_alike: impl Fn(usize, usize) -> bool,
) -> Result<HeldBytesLosses, String> {
    let aligned = aligned(held, none_held, seen_alike)?;
    if aligned.lost.is_empty() {
        return Err("nothing is left out".to_owned());
    }
    let held_object_of = held_objects_of(held, none_held, &aligned.kept)?;
    let adding = objects_naming_the_limit(none_held, &aligned.named, &held_object_of)?;
    let naming_in_both: Vec<usize> = aligned
        .kept
        .iter()
        .filter(|(_, found)| {
            none_held
                .get(*found)
                .is_some_and(|sighted| sighted.seen == Seen::HeldBytesLimit)
        })
        .map(|(_, found)| *found)
        .collect();
    let mut naming = objects_naming_the_limit(none_held, &naming_in_both, &held_object_of)?;
    naming.extend(adding.iter().map(|(object, holder)| (*object, *holder)));
    let lost: BTreeSet<usize> = aligned.lost.iter().copied().collect();
    let explains = |(object, holder): (&u64, &Holder), index: usize| {
        held.get(index)
            .is_some_and(|sighting| is_left_out_of(held, &lost, *object, *holder, sighting))
    };
    if let Some(unexplained) = aligned
        .lost
        .iter()
        .find(|index| !naming.iter().any(|named| explains(named, **index)))
    {
        return Err(format!(
            "sighting {unexplained} is left out where no object it belongs to names the held-bytes limit"
        ));
    }
    if let Some((idle, _)) = adding
        .iter()
        .find(|named| !aligned.lost.iter().any(|index| explains(*named, *index)))
    {
        return Err(format!(
            "object {idle} names the held-bytes limit but explains no loss"
        ));
    }
    let objects_adding_the_limit = adding
        .keys()
        .filter(|object| {
            !held
                .iter()
                .any(|sighted| sighted.object == **object && sighted.seen == Seen::HeldBytesLimit)
        })
        .count();
    Ok(HeldBytesLosses {
        lost: aligned.lost,
        objects_adding_the_limit,
    })
}

fn is_a_part_lost_whole(held: &[Sighted], lost: &BTreeSet<usize>, part: u64) -> bool {
    held.iter().enumerate().all(|(index, sighted)| {
        lost.contains(&index) || (sighted.object != part && sighted.parent != Some(part))
    })
}

fn are_its_script_views_lost_whole(held: &[Sighted], lost: &BTreeSet<usize>, ole2: u64) -> bool {
    held.iter().enumerate().all(|(index, sighted)| {
        lost.contains(&index) || !(sighted.object == ole2 && sighted.a_script)
    })
}

pub fn objects_correspond(
    held: &[Sighted],
    none_held: &[Sighted],
    kept: &[(usize, usize)],
) -> Result<(), String> {
    held_objects_of(held, none_held, kept).map(|_| ())
}

struct Aligned {
    kept: Vec<(usize, usize)>,
    lost: Vec<usize>,
    named: Vec<usize>,
}

fn aligned(
    held: &[Sighted],
    none_held: &[Sighted],
    seen_alike: impl Fn(usize, usize) -> bool,
) -> Result<Aligned, String> {
    let mut aligned = Aligned {
        kept: Vec::new(),
        lost: Vec::new(),
        named: Vec::new(),
    };
    let mut gap = Gap::default();
    let mut found = 0usize;
    for index in 0..held.len() {
        while none_held
            .get(found)
            .is_some_and(|next| next.seen == Seen::HeldBytesLimit && !seen_alike(index, found))
        {
            aligned.named_only_with_none_held(found, &mut gap, &seen_alike);
            found = found.saturating_add(1);
        }
        if found < none_held.len() && seen_alike(index, found) {
            aligned.kept.push((index, found));
            gap = Gap::default();
            found = found.saturating_add(1);
        } else {
            let a_limit = held
                .get(index)
                .is_some_and(|sighted| sighted.seen == Seen::HeldBytesLimit);
            aligned.seen_only_held_without_bound(index, a_limit, &mut gap, &seen_alike);
        }
    }
    for (left, sighted) in none_held.iter().enumerate().skip(found) {
        if sighted.seen != Seen::HeldBytesLimit {
            return Err(format!("sighting {left} is seen only with none held"));
        }
        aligned.named_only_with_none_held(left, &mut gap, &seen_alike);
    }
    Ok(aligned)
}

#[derive(Default)]
struct Gap {
    named: Vec<usize>,
    lost_limits: Vec<usize>,
}

impl Aligned {
    fn named_only_with_none_held(
        &mut self,
        found: usize,
        gap: &mut Gap,
        seen_alike: impl Fn(usize, usize) -> bool,
    ) {
        if let Some(at) = gap
            .lost_limits
            .iter()
            .position(|index| seen_alike(*index, found))
        {
            let index = gap.lost_limits.remove(at);
            self.lost.retain(|lost| *lost != index);
            self.kept.push((index, found));
        } else {
            self.named.push(found);
            gap.named.push(found);
        }
    }

    fn seen_only_held_without_bound(
        &mut self,
        index: usize,
        a_limit: bool,
        gap: &mut Gap,
        seen_alike: impl Fn(usize, usize) -> bool,
    ) {
        let common_limit = gap
            .named
            .iter()
            .position(|found| a_limit && seen_alike(index, *found));
        if let Some(at) = common_limit {
            let found = gap.named.remove(at);
            self.named.retain(|named| *named != found);
            self.kept.push((index, found));
        } else {
            self.lost.push(index);
            if a_limit {
                gap.lost_limits.push(index);
            }
        }
    }
}

fn held_objects_of(
    held: &[Sighted],
    none_held: &[Sighted],
    kept: &[(usize, usize)],
) -> Result<BTreeMap<u64, u64>, String> {
    let mut held_object_of = BTreeMap::new();
    let mut none_held_object_of = BTreeMap::new();
    let mut pair = |none: u64, held: u64| {
        let agrees = *held_object_of.entry(none).or_insert(held) == held
            && *none_held_object_of.entry(held).or_insert(none) == none;
        if agrees {
            Ok(())
        } else {
            Err(format!(
                "a sighting kept with none held belongs to object {none}, which is not the object {held} it belongs to held without bound"
            ))
        }
    };
    for (index, found) in kept {
        let (Some(held_sighting), Some(none_held_sighting)) =
            (held.get(*index), none_held.get(*found))
        else {
            continue;
        };
        pair(none_held_sighting.object, held_sighting.object)?;
        match (none_held_sighting.parent, held_sighting.parent) {
            (Some(none), Some(held)) => pair(none, held)?,
            (None, None) => {}
            (Some(_), None) | (None, Some(_)) => {
                return Err(format!(
                    "sighting {index} is kept with none held but in another object"
                ));
            }
        }
    }
    Ok(held_object_of)
}

fn objects_naming_the_limit(
    none_held: &[Sighted],
    named: &[usize],
    held_object_of: &BTreeMap<u64, u64>,
) -> Result<BTreeMap<u64, Holder>, String> {
    let mut naming = BTreeMap::new();
    for limit in named.iter().filter_map(|found| none_held.get(*found)) {
        let Some(object) = held_object_of.get(&limit.object) else {
            return Err(format!(
                "object {} names the held-bytes limit but is never seen alike held without bound",
                limit.object
            ));
        };
        naming.insert(*object, limit.within);
    }
    Ok(naming)
}

fn is_left_out_of(
    held: &[Sighted],
    lost: &BTreeSet<usize>,
    object: u64,
    holder: Holder,
    sighting: &Sighted,
) -> bool {
    let what_matching_saw = matches!(sighting.seen, Seen::Matched | Seen::Hashed | Seen::Alert);
    match holder {
        Holder::Ole2 => {
            sighting.object == object
                && sighting.a_script
                && what_matching_saw
                && are_its_script_views_lost_whole(held, lost, object)
        }
        Holder::Pdf => {
            (sighting.object == object && sighting.seen == Seen::ScriptFact)
                || (sighting.parent == Some(object)
                    && what_matching_saw
                    && is_a_part_lost_whole(held, lost, sighting.object))
        }
        Holder::Other => false,
    }
}

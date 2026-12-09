use debar_image::{Image, ObjectKind, OffsetAction};

use crate::pattern_scan::{PatternScanError, TypeFound};

pub(crate) struct TypesFound {
    most_files: Option<u64>,
    kinds: Vec<FoundOfOneKind>,
    arrivals: u64,
}

struct FoundOfOneKind {
    kind: ObjectKind,
    most_first_kept: usize,
    first: Vec<Arrival>,
    last_beyond_the_first: Option<Arrival>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Arrival {
    offset: u64,
    order: u64,
}

impl TypesFound {
    pub(crate) const fn new(most_files: Option<u64>) -> Self {
        Self {
            most_files,
            kinds: Vec::new(),
            arrivals: 0,
        }
    }

    pub(crate) fn found(
        &mut self,
        image: &Image<'_>,
        kind: ObjectKind,
        offset: u64,
    ) -> Result<(), PatternScanError> {
        let arrival = Arrival {
            offset,
            order: self.arrivals,
        };
        self.arrivals = self.arrivals.saturating_add(1);
        if let Some(of_the_kind) = self.kinds.iter_mut().find(|found| found.kind == kind) {
            of_the_kind.keep(arrival);
            return Ok(());
        }
        self.kinds.push(FoundOfOneKind {
            kind,
            most_first_kept: most_first_kept(image, kind, self.most_files)?,
            first: vec![arrival],
            last_beyond_the_first: None,
        });
        Ok(())
    }

    pub(crate) fn in_offset_order(&mut self) -> Vec<TypeFound> {
        let mut kept: Vec<(Arrival, ObjectKind)> = std::mem::take(&mut self.kinds)
            .into_iter()
            .flat_map(|found| {
                let kind = found.kind;
                found
                    .first
                    .into_iter()
                    .chain(found.last_beyond_the_first)
                    .map(move |arrival| (arrival, kind))
            })
            .collect();
        kept.sort_unstable_by_key(|(arrival, _)| *arrival);
        kept.into_iter()
            .map(|(arrival, kind)| TypeFound {
                kind,
                offset: arrival.offset,
            })
            .collect()
    }
}

impl FoundOfOneKind {
    fn keep(&mut self, arrival: Arrival) {
        let place = self.first.partition_point(|kept| *kept < arrival);
        let beyond_the_first = if self.first.len() < self.most_first_kept {
            self.first.insert(place, arrival);
            None
        } else if place < self.first.len() {
            self.first.insert(place, arrival);
            self.first.pop()
        } else {
            Some(arrival)
        };
        self.last_beyond_the_first = self.last_beyond_the_first.max(beyond_the_first);
    }
}

fn most_first_kept(
    image: &Image<'_>,
    kind: ObjectKind,
    most_files: Option<u64>,
) -> Result<usize, PatternScanError> {
    let Some(kinds) = image.object_kinds()? else {
        return Ok(1);
    };
    let offset_action = kinds
        .describe(kind)
        .map_err(PatternScanError::Kinds)?
        .and_then(|description| description.offset_action);
    let acted_on = match offset_action {
        None => Some(0),
        Some(OffsetAction::Embedded(embedded)) if embedded.recorded_up_to_the_file_count => {
            most_files
        }
        Some(
            OffsetAction::Recorded | OffsetAction::RetypesTheObject | OffsetAction::Embedded(_),
        ) => Some(u64::from(kinds.typing_rules().most_found_at_offsets)),
    };
    Ok(acted_on
        .and_then(|acted_on| usize::try_from(acted_on.saturating_add(1)).ok())
        .unwrap_or(usize::MAX))
}

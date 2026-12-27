use debar_image::{ExecutableAnchor, Placement};

use crate::places_marked::PlacesMarked;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExecutableLayout {
    pub entry_point: u32,
    pub sections: Vec<ExecutableSection>,
    pub version_information: PlacesMarked,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VersionInformationNeed {
    Wanted,
    NotWanted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExecutableSection {
    pub start: u32,
    pub length: u32,
}

pub(crate) fn placed_range(
    placement: Placement,
    object_length: u64,
    layout: LayoutState<'_>,
) -> Option<(u64, u64)> {
    let last_position = object_length.checked_sub(1)?;
    let length = u32::try_from(object_length).unwrap_or(u32::MAX);
    let (first, last) = match (placement, layout) {
        (Placement::Anywhere, _)
        | (Placement::BeforeEnd { .. }, LayoutState::Missing)
        | (Placement::InExecutable { .. }, LayoutState::Missing | LayoutState::NotExecutable) => {
            None
        }
        (Placement::FromStart { distance, shift }, _) => shifted(distance, shift),
        (Placement::BeforeEnd { distance, shift }, _) => {
            shifted(length.wrapping_sub(distance), shift)
        }
        (Placement::InExecutable { anchor, shift }, LayoutState::Known(layout)) => {
            executable_range(anchor, shift, length, layout)
        }
    }?;
    (first <= last_position).then_some((first, last.min(last_position)))
}

pub(crate) const fn version_information_of<'l>(
    placement: Placement,
    layout: LayoutState<'l>,
) -> Option<&'l PlacesMarked> {
    match (placement, layout) {
        (
            Placement::InExecutable {
                anchor: ExecutableAnchor::VersionInformation,
                ..
            },
            LayoutState::Known(layout),
        ) => Some(&layout.version_information),
        _ => None,
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) enum LayoutState<'l> {
    NotExecutable,
    Missing,
    Known(&'l ExecutableLayout),
}

fn shifted(start: u32, shift: u32) -> Option<(u64, u64)> {
    let last = start.wrapping_add(shift);
    (last >= start).then_some((u64::from(start), u64::from(last)))
}

fn executable_range(
    anchor: ExecutableAnchor,
    shift: u32,
    object_length: u32,
    layout: &ExecutableLayout,
) -> Option<(u64, u64)> {
    let section = |index: u32| layout.sections.get(usize::try_from(index).ok()?);
    match anchor {
        ExecutableAnchor::AfterEntryPoint { distance } => {
            shifted(layout.entry_point.wrapping_add(distance), shift)
        }
        ExecutableAnchor::BeforeEntryPoint { distance } => {
            shifted(layout.entry_point.wrapping_sub(distance), shift)
        }
        ExecutableAnchor::SectionStart {
            section: index,
            distance,
        } => shifted(section(index)?.start.wrapping_add(distance), shift),
        ExecutableAnchor::LastSectionStart { distance } => {
            shifted(layout.sections.last()?.start.wrapping_add(distance), shift)
        }
        ExecutableAnchor::WholeSection {
            section: index,
            start_only_from_length,
        } => {
            let section = section(index)?;
            if start_only_from_length.is_some_and(|from| object_length >= from) {
                return Some((u64::from(section.start), u64::from(section.start)));
            }
            let last = section
                .start
                .wrapping_add(section.length)
                .wrapping_add(shift);
            (last >= section.start).then_some((u64::from(section.start), u64::from(last)))
        }
        ExecutableAnchor::BeforeEnd { distance } => {
            shifted(object_length.wrapping_sub(distance), shift)
        }
        ExecutableAnchor::VersionInformation => None,
    }
}

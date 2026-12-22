use debar_formats::{ChargedRoom, ObjectWindow};

const FIRST_WINDOWS_KEPT: usize = 4;

#[derive(Debug, Default)]
pub(crate) struct BytesAccountedFor {
    windows: Vec<ObjectWindow>,
    rooms: Vec<ChargedRoom>,
}

impl BytesAccountedFor {
    pub(crate) fn add_where_there_is_room(
        &mut self,
        window: ObjectWindow,
        charge: impl FnOnce(u64) -> Option<ChargedRoom>,
    ) {
        if let Some(last) = self.windows.last_mut()
            && last.offset.saturating_add(last.length) == window.offset
        {
            last.length = last.length.saturating_add(window.length);
            return;
        }
        if self.windows.len() == self.windows.capacity() {
            let more = self.windows.capacity().max(FIRST_WINDOWS_KEPT);
            let bytes = u64::try_from(more.saturating_mul(size_of::<ObjectWindow>()));
            let Some(room) = bytes.ok().and_then(charge) else {
                return;
            };
            self.rooms.push(room);
            self.windows.reserve_exact(more);
        }
        self.windows.push(window);
    }

    pub(crate) fn hold(&self, offset: u64) -> bool {
        self.windows.iter().any(|window| {
            offset
                .checked_sub(window.offset)
                .is_some_and(|into| into < window.length)
        })
    }

    pub(crate) fn windows_looked_through(&self) -> u64 {
        u64::try_from(self.windows.len()).unwrap_or(u64::MAX)
    }
}

#[cfg(test)]
mod tests {
    use debar_formats::ProducedBytesHeld;

    use super::*;

    fn window(offset: u64, length: u64) -> ObjectWindow {
        ObjectWindow { offset, length }
    }

    #[test]
    fn an_offset_is_accounted_for_only_inside_a_window_taken() {
        let held = ProducedBytesHeld::default();
        let mut accounted = BytesAccountedFor::default();
        for taken in [window(512, 512), window(1024, 512), window(4096, 10)] {
            accounted.add_where_there_is_room(taken, |bytes| {
                Some(ChargedRoom::charged_to(&held, bytes))
            });
        }

        for (offset, expected) in [
            (511, false),
            (512, true),
            (1535, true),
            (1536, false),
            (4105, true),
            (4106, false),
        ] {
            assert_eq!(accounted.hold(offset), expected, "offset {offset}");
        }
        assert_eq!(accounted.windows_looked_through(), 2);
    }

    #[test]
    fn a_window_there_is_no_room_for_is_not_accounted_for() {
        let mut accounted = BytesAccountedFor::default();

        accounted.add_where_there_is_room(window(0, 10), |_| None);

        assert!(!accounted.hold(0));
    }
}

use der::{Decode as _, Header, Reader as _, SliceReader, Tag};

const SHORTEST_MEMBER: usize = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SetsRefused {
    Unreadable,
    MoreMembersThan { most: usize },
}

impl From<der::Error> for SetsRefused {
    fn from(_: der::Error) -> Self {
        Self::Unreadable
    }
}

struct Opened {
    end: u32,
    members_left: Option<usize>,
}

pub(crate) fn refuse_sets_of_more_than(most: usize, encoded: &[u8]) -> Result<(), SetsRefused> {
    let too_many = SetsRefused::MoreMembersThan { most };
    let mut reader = SliceReader::new(encoded)?;
    let mut opened: Vec<Opened> = Vec::new();
    while !reader.is_finished() {
        while opened
            .last()
            .is_some_and(|value| value.end == u32::from(reader.position()))
        {
            opened.pop();
        }
        let header = Header::decode(&mut reader)?;
        let end = u32::from(reader.position())
            .checked_add(u32::from(header.length))
            .ok_or(SetsRefused::Unreadable)?;
        if end
            > opened
                .last()
                .map_or(u32::from(reader.input_len()), |holder| holder.end)
        {
            return Err(SetsRefused::Unreadable);
        }
        if let Some(left) = opened
            .last_mut()
            .and_then(|holder| holder.members_left.as_mut())
        {
            *left = left.checked_sub(1).ok_or(too_many)?;
        }
        let may_be_a_set = header.tag == Tag::Set || header.tag.is_context_specific();
        if header.tag.is_constructed() {
            opened.push(Opened {
                end,
                members_left: may_be_a_set.then_some(most),
            });
        } else {
            let value = reader.read_slice(header.length)?;
            if may_be_a_set && value.len() / SHORTEST_MEMBER > most {
                return Err(too_many);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    const MOST: usize = 16;
    const NULL: [u8; 2] = [0x05, 0x00];
    const TOO_MANY: Result<(), SetsRefused> = Err(SetsRefused::MoreMembersThan { most: MOST });

    fn value(tag: u8, contents: &[u8]) -> Vec<u8> {
        let length = u16::try_from(contents.len()).unwrap().to_be_bytes();
        let short = u8::try_from(contents.len())
            .ok()
            .filter(|short| *short < 0x80);
        let mut encoded = vec![tag];
        match (short, length) {
            (Some(short), _) => encoded.push(short),
            (None, [0, low]) => encoded.extend([0x81, low]),
            (None, [high, low]) => encoded.extend([0x82, high, low]),
        }
        encoded.extend_from_slice(contents);
        encoded
    }

    fn judged(encoded: &[u8]) -> Result<(), SetsRefused> {
        refuse_sets_of_more_than(MOST, encoded)
    }

    #[test]
    fn a_set_or_a_field_that_may_hold_one_has_at_most_the_members_allowed_at_any_depth() {
        for tag in [0x31, 0xa0, 0xa1] {
            let within = value(tag, &NULL.repeat(MOST));
            let beyond = value(tag, &NULL.repeat(MOST + 1));
            assert_eq!(judged(&within), Ok(()));
            assert_eq!(judged(&beyond), TOO_MANY);
            for around in [0x30, 0x31, 0xa3] {
                assert_eq!(judged(&value(around, &within)), Ok(()));
                assert_eq!(judged(&value(around, &beyond)), TOO_MANY);
            }
            let one_after_another = value(0x30, &within.repeat(40));
            assert_eq!(judged(&one_after_another), Ok(()));
        }
    }

    #[test]
    fn a_field_that_hides_its_members_is_judged_by_as_many_as_it_has_room_for() {
        let room_for = |members: usize| value(0x80, &NULL.repeat(members));
        assert_eq!(judged(&room_for(MOST)), Ok(()));
        assert_eq!(judged(&room_for(MOST + 1)), TOO_MANY);
    }

    #[test]
    fn a_sequence_and_a_value_of_bytes_may_be_of_any_length() {
        assert_eq!(judged(&value(0x30, &NULL.repeat(1_000))), Ok(()));
        assert_eq!(judged(&value(0x04, &NULL.repeat(1_000))), Ok(()));
    }

    #[test]
    fn a_value_that_ends_past_the_one_that_holds_it_or_past_the_end_is_unreadable() {
        let past_its_holder = [&[0x30, 0x03][..], &[0x04, 0x02, 0x00, 0x00]].concat();
        for encoded in [&past_its_holder[..], &[0x30, 0x04, 0x05, 0x00], &[0x30]] {
            assert_eq!(judged(encoded), Err(SetsRefused::Unreadable));
        }
    }

    #[test]
    fn values_held_in_one_another_thousands_deep_are_read_without_recursion() {
        let mut encoded = NULL.to_vec();
        for _ in 0..10_000 {
            encoded = value(0x30, &encoded);
        }
        assert_eq!(judged(&encoded), Ok(()));
    }
}

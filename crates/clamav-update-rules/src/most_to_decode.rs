use der::{Decode as _, Header, Reader as _, SliceReader, Tag};

const SHORTEST_VALUE: usize = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BeyondTheMost {
    Unreadable,
    MembersOfASet,
    Values,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct MostToDecode {
    pub(crate) members_of_a_set: usize,
    pub(crate) values: usize,
}

impl From<der::Error> for BeyondTheMost {
    fn from(_: der::Error) -> Self {
        Self::Unreadable
    }
}

struct Opened {
    end: u32,
    members_left: Option<usize>,
}

pub(crate) fn refuse_more_than(most: MostToDecode, encoded: &[u8]) -> Result<(), BeyondTheMost> {
    let mut values_left = most.values;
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
        values_left = values_left.checked_sub(1).ok_or(BeyondTheMost::Values)?;
        let end = u32::from(reader.position())
            .checked_add(u32::from(header.length))
            .ok_or(BeyondTheMost::Unreadable)?;
        if end
            > opened
                .last()
                .map_or(u32::from(reader.input_len()), |holder| holder.end)
        {
            return Err(BeyondTheMost::Unreadable);
        }
        if let Some(left) = opened
            .last_mut()
            .and_then(|holder| holder.members_left.as_mut())
        {
            *left = left.checked_sub(1).ok_or(BeyondTheMost::MembersOfASet)?;
        }
        let may_be_a_set = header.tag == Tag::Set || header.tag.is_context_specific();
        if header.tag.is_constructed() {
            opened.push(Opened {
                end,
                members_left: may_be_a_set.then_some(most.members_of_a_set),
            });
        } else {
            let value = reader.read_slice(header.length)?;
            if may_be_a_set {
                let room_for = value.len() / SHORTEST_VALUE;
                if room_for > most.members_of_a_set {
                    return Err(BeyondTheMost::MembersOfASet);
                }
                values_left = values_left
                    .checked_sub(room_for)
                    .ok_or(BeyondTheMost::Values)?;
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
    const MOST_VALUES: usize = 2_048;
    const NULL: [u8; 2] = [0x05, 0x00];
    const TOO_MANY: Result<(), BeyondTheMost> = Err(BeyondTheMost::MembersOfASet);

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

    fn judged(encoded: &[u8]) -> Result<(), BeyondTheMost> {
        let most = MostToDecode {
            members_of_a_set: MOST,
            values: MOST_VALUES,
        };
        refuse_more_than(most, encoded)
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
    fn the_values_are_counted_at_every_depth_and_where_a_field_may_hide_them() {
        let within = value(0x30, &NULL.repeat(MOST_VALUES - 1));
        let beyond = value(0x30, &NULL.repeat(MOST_VALUES));
        assert_eq!(judged(&within), Ok(()));
        assert_eq!(judged(&beyond), Err(BeyondTheMost::Values));
        let sets = |members: usize| value(0x30, &value(0x31, &NULL.repeat(members)).repeat(200));
        assert_eq!(judged(&sets(9)), Ok(()));
        assert_eq!(judged(&sets(10)), Err(BeyondTheMost::Values));
        let hidden = |members: usize| value(0x30, &value(0x80, &NULL.repeat(members)).repeat(200));
        assert_eq!(judged(&hidden(9)), Ok(()));
        assert_eq!(judged(&hidden(10)), Err(BeyondTheMost::Values));
    }

    #[test]
    fn a_sequence_and_a_value_of_bytes_may_be_of_any_length_within_the_values_allowed() {
        assert_eq!(judged(&value(0x30, &NULL.repeat(1_000))), Ok(()));
        assert_eq!(judged(&value(0x04, &NULL.repeat(1_000))), Ok(()));
    }

    #[test]
    fn a_value_that_ends_past_the_one_that_holds_it_or_past_the_end_is_unreadable() {
        let past_its_holder = [&[0x30, 0x03][..], &[0x04, 0x02, 0x00, 0x00]].concat();
        for encoded in [&past_its_holder[..], &[0x30, 0x04, 0x05, 0x00], &[0x30]] {
            assert_eq!(judged(encoded), Err(BeyondTheMost::Unreadable));
        }
    }

    #[test]
    fn values_held_in_one_another_are_read_without_recursion() {
        let mut encoded = NULL.to_vec();
        for _ in 1..MOST_VALUES {
            encoded = value(0x30, &encoded);
        }
        assert_eq!(judged(&encoded), Ok(()));
    }
}

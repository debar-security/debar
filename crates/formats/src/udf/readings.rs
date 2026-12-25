#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Thing {
    Partition { number: u16 },
    MetadataFileOfAMap { nth: usize },
    VirtualTableIn { partition: u16 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct NthReading(usize);

pub struct Reading {
    this: NthReading,
    stated_several_ways: Option<Thing>,
    another_is_left: bool,
    some_can_only_be_named: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LeftByAReading {
    pub to_another_one: Option<NthReading>,
    pub some_can_only_be_named: bool,
}

impl Reading {
    pub const fn of(this: NthReading) -> Self {
        Self {
            this,
            stated_several_ways: None,
            another_is_left: false,
            some_can_only_be_named: false,
        }
    }

    pub fn taken<T>(
        &mut self,
        thing: Thing,
        mut every_statement: impl ExactSizeIterator<Item = T>,
    ) -> Option<T> {
        let statements = every_statement.len();
        if statements > 1 {
            let first = *self.stated_several_ways.get_or_insert(thing);
            self.some_can_only_be_named |= first != thing;
        }
        self.another_is_left |= statements > self.this.0.saturating_add(1);
        every_statement.nth(self.this.0.min(statements.saturating_sub(1)))
    }

    pub fn left(&self) -> LeftByAReading {
        LeftByAReading {
            to_another_one: self
                .another_is_left
                .then(|| NthReading(self.this.0.saturating_add(1))),
            some_can_only_be_named: self.some_can_only_be_named,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PARTITION: Thing = Thing::Partition { number: 0 };
    const METADATA: Thing = Thing::MetadataFileOfAMap { nth: 1 };

    fn every_reading(partitions: &[u8], metadata_files: &[u8]) -> (Vec<(u8, u8)>, bool) {
        let mut read = Vec::new();
        let mut next = Some(NthReading::default());
        let mut named = false;
        while let Some(this) = next {
            let mut reading = Reading::of(this);
            read.push((
                reading
                    .taken(PARTITION, partitions.iter().copied())
                    .unwrap(),
                reading
                    .taken(METADATA, metadata_files.iter().copied())
                    .unwrap(),
            ));
            let left = reading.left();
            named |= left.some_can_only_be_named;
            next = left.to_another_one;
        }
        (read, named)
    }

    #[test]
    fn a_thing_stated_several_ways_is_read_in_each() {
        assert_eq!(every_reading(&[1], &[7]), (vec![(1, 7)], false));
        assert_eq!(
            every_reading(&[1, 2, 3], &[7]),
            (vec![(1, 7), (2, 7), (3, 7)], false)
        );
    }

    #[test]
    fn two_things_each_stated_several_ways_are_named() {
        assert_eq!(
            every_reading(&[1, 2], &[7, 8, 9]),
            (vec![(1, 7), (2, 8), (2, 9)], true)
        );
    }
}

use debar_matching::WorkMeter;

#[derive(Default)]
pub struct ReadAhead(Vec<Reader>);

struct Reader {
    work: WorkMeter,
    earned: u64,
    spent: u64,
}

impl ReadAhead {
    pub fn earned_by_decoding_again(&mut self, work: &WorkMeter, units: u64) {
        if let Some(reader) = self.of(work) {
            reader.earned = reader.earned.saturating_add(units);
        } else {
            self.0.push(Reader {
                work: work.clone(),
                earned: units,
                spent: 0,
            });
        }
    }

    pub fn spent(&mut self, work: &WorkMeter, units: u64) {
        if let Some(reader) = self.of(work) {
            reader.spent = reader.spent.saturating_add(units);
        }
    }

    pub fn may_go_on(&mut self, work: &WorkMeter) -> bool {
        self.of(work)
            .is_some_and(|reader| reader.earned > reader.spent)
    }

    fn of(&mut self, work: &WorkMeter) -> Option<&mut Reader> {
        self.0
            .iter_mut()
            .find(|reader| reader.work.is_the_same_as(work))
    }
}

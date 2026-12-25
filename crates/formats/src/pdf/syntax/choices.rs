pub const ALTERNATIVES_TOLD_APART: usize = 16;

#[derive(Debug, Clone, Copy)]
struct Choice {
    taken: usize,
    of: usize,
}

#[derive(Debug, Default)]
pub struct Choices {
    made: Vec<Choice>,
    next: usize,
}

impl Choices {
    pub fn one_of<V>(&mut self, options: Vec<V>) -> Option<V> {
        if options.len() < 2 {
            return options.into_iter().next();
        }
        let at = self.next;
        self.next = self.next.saturating_add(1);
        if at >= self.made.len() {
            self.made.push(Choice {
                taken: 0,
                of: options.len(),
            });
        }
        let taken = self.made.get(at).map_or(0, |choice| choice.taken);
        options.into_iter().nth(taken)
    }

    pub fn next_combination(&mut self) -> bool {
        self.made.truncate(self.next);
        self.next = 0;
        while let Some(last) = self.made.last_mut() {
            last.taken = last.taken.saturating_add(1);
            if last.taken < last.of {
                return true;
            }
            self.made.pop();
        }
        false
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MoreThanAreToldApart;

pub fn told_apart<V: PartialEq>(
    alternatives: &mut Vec<V>,
    another: V,
) -> Result<(), MoreThanAreToldApart> {
    if alternatives.contains(&another) {
        return Ok(());
    }
    if alternatives.len() >= ALTERNATIVES_TOLD_APART {
        return Err(MoreThanAreToldApart);
    }
    alternatives.push(another);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::Choices;

    #[test]
    fn every_combination_is_made_once_though_a_choice_decides_which_others_there_are() {
        let mut choices = Choices::default();
        let mut made = Vec::new();
        loop {
            let first = choices.one_of(vec!['a', 'b']);
            let alone = choices.one_of(vec!['-']);
            let second = if first == Some('a') {
                choices.one_of(vec!['1', '2', '3'])
            } else {
                None
            };
            made.push([first, alone, second]);
            if !choices.next_combination() {
                break;
            }
        }
        let made: Vec<String> = made
            .iter()
            .map(|options| options.iter().flatten().collect())
            .collect();
        assert_eq!(made, ["a-1", "a-2", "a-3", "b-"]);
    }
}

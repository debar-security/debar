const FEWEST_BYTES_ALLOWED_AT_FIRST: usize = 1024;
const MOST_BYTES_ALLOWED_AT_FIRST: usize = 64 * 1024;

pub(crate) struct WalkAllowance {
    bytes_left: u64,
    bytes_for_a_byte_reached: u64,
    reached: usize,
}

impl WalkAllowance {
    pub(crate) fn of(bytes_for_a_byte_reached: u64, object_length: usize) -> Self {
        let at_first =
            object_length.clamp(FEWEST_BYTES_ALLOWED_AT_FIRST, MOST_BYTES_ALLOWED_AT_FIRST);
        Self {
            bytes_left: u64::try_from(at_first).unwrap_or(u64::MAX),
            bytes_for_a_byte_reached,
            reached: 0,
        }
    }

    pub(crate) fn reach(&mut self, at: usize) {
        let further = u64::try_from(at.saturating_sub(self.reached)).unwrap_or(u64::MAX);
        self.bytes_left = self
            .bytes_left
            .saturating_add(further.saturating_mul(self.bytes_for_a_byte_reached));
        self.reached = self.reached.max(at);
    }

    pub(crate) const fn walk(&mut self, bytes: u64) {
        self.bytes_left = self.bytes_left.saturating_sub(bytes);
    }

    pub(crate) const fn is_spent(&self) -> bool {
        self.bytes_left == 0
    }
}

#[cfg(test)]
mod tests {
    use super::WalkAllowance;

    #[test]
    fn what_may_be_walked_grows_only_with_bytes_reached_for_the_first_time() {
        let mut allowance = WalkAllowance::of(2, 5_000);
        allowance.walk(5_000);
        assert!(allowance.is_spent());

        allowance.reach(10);
        allowance.walk(19);
        assert!(!allowance.is_spent());

        allowance.reach(10);
        allowance.walk(1);
        assert!(allowance.is_spent());
    }
}

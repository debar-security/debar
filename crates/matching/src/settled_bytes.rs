use debar_image::LONG_ANCHOR_LENGTH;

const BYTES_BESIDE_A_POSITION: u64 = 1 << (i8::BITS - 1);
const LONGEST_OBJECT_START_AWAITED: u64 = 1 << 17;

#[derive(Clone, Copy)]
pub(crate) struct FedBytes<'b> {
    pub(crate) held: &'b [u8],
    pub(crate) first_held: u64,
    pub(crate) object_length: u64,
}

impl<'b> FedBytes<'b> {
    fn fed(&self) -> u64 {
        self.first_held
            .saturating_add(u64::try_from(self.held.len()).unwrap_or(u64::MAX))
    }

    pub(crate) fn settled_before(&self) -> u64 {
        let fed = self.fed();
        if fed >= self.object_length {
            self.object_length
        } else {
            fed.saturating_sub(BYTES_BESIDE_A_POSITION)
        }
    }

    pub(crate) fn settled_between(&self, from: u64, to: u64) -> Option<SettledPositions<'b>> {
        if from.saturating_sub(BYTES_BESIDE_A_POSITION) < self.first_held {
            return None;
        }
        let first = usize::try_from(from.checked_sub(self.first_held)?).ok()?;
        let count = to.min(self.settled_before()).saturating_sub(from);
        Some(SettledPositions {
            held: self.held,
            first,
            first_position: from,
            count: usize::try_from(count).ok()?,
        })
    }

    pub(crate) fn object_start(&self, wanted: u64) -> Option<ObjectStart<'b>> {
        let length = self
            .object_length
            .min(wanted)
            .min(LONGEST_OBJECT_START_AWAITED);
        if self.first_held > 0 {
            return None;
        }
        self.held
            .get(..usize::try_from(length).ok()?)
            .map(ObjectStart)
    }
}

pub(crate) const fn oldest_beside(position: u64) -> u64 {
    position.saturating_sub(BYTES_BESIDE_A_POSITION)
}

pub(crate) struct SettledPositions<'b> {
    held: &'b [u8],
    first: usize,
    first_position: u64,
    count: usize,
}

impl<'b> SettledPositions<'b> {
    pub(crate) fn count(&self) -> usize {
        self.count
    }

    pub(crate) fn position(&self, at: usize) -> u64 {
        self.first_position
            .saturating_add(u64::try_from(at).unwrap_or(u64::MAX))
    }

    pub(crate) fn anchors(&self) -> &'b [u8] {
        let end = self
            .first
            .saturating_add(self.count)
            .saturating_add(LONG_ANCHOR_LENGTH - 1)
            .min(self.held.len());
        self.held.get(self.first..end).unwrap_or_default()
    }

    #[inline]
    pub(crate) fn beside(&self, at: usize) -> BytesBeside<'b> {
        BytesBeside {
            held: self.held,
            position: self.first.saturating_add(at),
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) struct BytesBeside<'b> {
    held: &'b [u8],
    position: usize,
}

impl BytesBeside<'_> {
    #[inline]
    pub(crate) fn inside_the_object(&self, offset: i8) -> Option<u8> {
        let at = self.position.checked_add_signed(isize::from(offset))?;
        self.held.get(at).copied()
    }
}

pub(crate) struct ObjectStart<'b>(&'b [u8]);

impl<'b> ObjectStart<'b> {
    pub(crate) fn bytes(&self) -> &'b [u8] {
        self.0
    }
}

pub const MOST_PLANE_BYTES_OF_A_PICTURE: u64 = 1_435_443_200;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Plane(pub u32);

pub trait PicturePlanes<E> {
    fn memory_held_for(&self, plane_bytes: u64) -> u64;

    fn planes(&mut self, lengths: &[u64]) -> Result<Vec<Plane>, E>;

    fn read(&mut self, plane: Plane, at: u64, into: &mut [u8]) -> Result<(), E>;

    fn write(&mut self, plane: Plane, at: u64, bytes: &[u8]) -> Result<(), E>;
}

#[derive(Default)]
pub struct PlanesInMemory {
    planes: Vec<Vec<u8>>,
}

impl PlanesInMemory {
    fn span(&mut self, plane: Plane, at: u64, length: usize) -> Option<&mut [u8]> {
        let start = usize::try_from(at).ok()?;
        let end = start.checked_add(length)?;
        self.planes
            .get_mut(usize::try_from(plane.0).ok()?)?
            .get_mut(start..end)
    }
}

impl<E> PicturePlanes<E> for PlanesInMemory {
    fn memory_held_for(&self, plane_bytes: u64) -> u64 {
        plane_bytes
    }

    fn planes(&mut self, lengths: &[u64]) -> Result<Vec<Plane>, E> {
        Ok(lengths
            .iter()
            .map(|length| {
                let index = u32::try_from(self.planes.len()).unwrap_or(u32::MAX);
                self.planes
                    .push(vec![0; usize::try_from(*length).unwrap_or(0)]);
                Plane(index)
            })
            .collect())
    }

    fn read(&mut self, plane: Plane, at: u64, into: &mut [u8]) -> Result<(), E> {
        match self.span(plane, at, into.len()) {
            Some(kept) => into.copy_from_slice(kept),
            None => into.fill(0),
        }
        Ok(())
    }

    fn write(&mut self, plane: Plane, at: u64, bytes: &[u8]) -> Result<(), E> {
        if let Some(kept) = self.span(plane, at, bytes.len()) {
            kept.copy_from_slice(bytes);
        }
        Ok(())
    }
}

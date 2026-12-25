use debar_matching::SevenZipHeaderWork;

use crate::seven_zip::folder::Folder;
use crate::seven_zip::header_meter::HeaderMeter;
use crate::seven_zip::header_reader::Unread;

#[derive(Debug, Default)]
pub struct Folders(Vec<Folder>);

impl Folders {
    pub fn list(&mut self, folder: Folder) {
        self.0.push(folder);
    }

    pub const fn count(&self) -> usize {
        self.0.len()
    }

    pub const fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn only_one(&self) -> Option<&Folder> {
        match self.0.as_slice() {
            [folder] => Some(folder),
            _ => None,
        }
    }

    pub fn folder(&self, index: u32) -> Option<&Folder> {
        self.0.get(usize::try_from(index).ok()?)
    }

    pub fn walked(&self, meter: &HeaderMeter) -> Result<std::slice::Iter<'_, Folder>, Unread> {
        self.pay_for_a_walk(meter)?;
        Ok(self.0.iter())
    }

    pub fn walked_to_change_them(
        &mut self,
        meter: &HeaderMeter,
    ) -> Result<std::slice::IterMut<'_, Folder>, Unread> {
        self.pay_for_a_walk(meter)?;
        Ok(self.0.iter_mut())
    }

    fn pay_for_a_walk(&self, meter: &HeaderMeter) -> Result<(), Unread> {
        meter.pay(SevenZipHeaderWork::FoldersWalked {
            folders: self.count(),
        })
    }
}

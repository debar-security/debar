use debar_matching::{SevenZipHeaderWork, WorkMeter};

use crate::seven_zip::header_reader::Unread;

#[derive(Debug, Clone)]
pub struct HeaderMeter(WorkMeter);

impl HeaderMeter {
    pub const fn charging(work: WorkMeter) -> Self {
        Self(work)
    }

    pub fn pay(&self, walked: SevenZipHeaderWork) -> Result<(), Unread> {
        self.0
            .charge_seven_zip_header_within_the_budget(walked)
            .map_err(|_| Unread::WorkSpent)
    }
}

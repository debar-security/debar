use crate::rar::headers::EntryData;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeclaredSize {
    Stated(u64),
    Unknown,
    ReadAsNegative,
}

impl DeclaredSize {
    pub const fn plain_bytes_written(self) -> u64 {
        match self {
            Self::Stated(size) => size,
            Self::Unknown => u64::MAX,
            Self::ReadAsNegative => 0,
        }
    }

    pub const fn filtered_blocks_written(self) -> bool {
        match self {
            Self::Stated(_) | Self::Unknown => true,
            Self::ReadAsNegative => false,
        }
    }

    pub const fn plain_bytes_counted_after(self, written: u64) -> bool {
        match self {
            Self::Stated(size) => written < size,
            Self::Unknown => true,
            Self::ReadAsNegative => false,
        }
    }

    pub const fn passed_by(self, written: u64) -> bool {
        match self {
            Self::Stated(size) => written > size,
            Self::Unknown => false,
            Self::ReadAsNegative => true,
        }
    }

    pub fn of(data: &EntryData) -> Self {
        match data.declared_size {
            None => Self::Unknown,
            Some(size) if i64::try_from(size).is_err() => Self::ReadAsNegative,
            Some(size) => Self::Stated(size),
        }
    }
}

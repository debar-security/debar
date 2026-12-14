use crate::cabinet::catalogue::CabinetFile;

pub struct KeptUntil {
    folders: Vec<FolderFiles>,
}

#[derive(Default)]
struct FolderFiles {
    scanned_lengths: Vec<u64>,
    furthest_end_within: Vec<u64>,
    furthest_offset_beyond: Vec<u64>,
}

struct ScannedFile {
    offset: u64,
    length: u64,
}

impl KeptUntil {
    pub fn of(files: &[CabinetFile], folders: usize, largest_file_end: u64) -> Self {
        let mut by_folder: Vec<Vec<ScannedFile>> = (0..folders).map(|_| Vec::new()).collect();
        for file in files {
            let offset = u64::from(file.offset);
            let length = u64::from(file.length).min(largest_file_end.saturating_sub(offset));
            if offset > largest_file_end || length == 0 {
                continue;
            }
            if let Some(folder) = by_folder.get_mut(usize::from(file.folder)) {
                folder.push(ScannedFile { offset, length });
            }
        }
        Self {
            folders: by_folder.into_iter().map(FolderFiles::indexed).collect(),
        }
    }

    pub fn in_folder(&self, folder: u16, room: u64) -> u64 {
        self.folders
            .get(usize::from(folder))
            .map_or(0, |files| files.kept_until(room))
    }
}

impl FolderFiles {
    fn indexed(mut files: Vec<ScannedFile>) -> Self {
        files.sort_unstable_by_key(|file| file.length);
        let scanned_lengths = files.iter().map(|file| file.length).collect();
        let furthest_end_within = files
            .iter()
            .scan(0u64, |furthest, file| {
                *furthest = (*furthest).max(file.offset.saturating_add(file.length));
                Some(*furthest)
            })
            .collect();
        let mut furthest_offset_beyond: Vec<u64> = files
            .iter()
            .rev()
            .scan(0u64, |furthest, file| {
                *furthest = (*furthest).max(file.offset);
                Some(*furthest)
            })
            .collect();
        furthest_offset_beyond.reverse();
        Self {
            scanned_lengths,
            furthest_end_within,
            furthest_offset_beyond,
        }
    }

    fn kept_until(&self, room: u64) -> u64 {
        if room == 0 {
            return 0;
        }
        let whole = self
            .scanned_lengths
            .partition_point(|length| *length <= room);
        let furthest_whole = whole
            .checked_sub(1)
            .and_then(|last| self.furthest_end_within.get(last))
            .copied()
            .unwrap_or(0);
        let furthest_cut = self
            .furthest_offset_beyond
            .get(whole)
            .map_or(0, |offset| offset.saturating_add(room));
        furthest_whole.max(furthest_cut)
    }
}

#[cfg(test)]
mod tests {
    use super::KeptUntil;
    use crate::cabinet::catalogue::CabinetFile;

    const LARGEST_FILE_END: u64 = 1000;

    fn file(folder: u16, offset: u32, length: u32) -> CabinetFile {
        CabinetFile {
            length,
            offset,
            folder,
            name_at: 0,
            name_length: 0,
        }
    }

    fn walked_whole(files: &[CabinetFile], folder: u16, room: u64) -> u64 {
        files
            .iter()
            .filter(|file| file.folder == folder && u64::from(file.offset) <= LARGEST_FILE_END)
            .filter_map(|file| {
                let offset = u64::from(file.offset);
                let scanned = u64::from(file.length)
                    .min(room)
                    .min(LARGEST_FILE_END.saturating_sub(offset));
                (scanned > 0).then(|| offset.saturating_add(scanned))
            })
            .max()
            .unwrap_or(0)
    }

    #[test]
    fn the_folder_is_kept_until_the_furthest_byte_any_of_its_files_scans() {
        let files: Vec<CabinetFile> = (0..60u32)
            .map(|at| {
                file(
                    u16::from(at % 3 == 0),
                    at.wrapping_mul(37) % 1100,
                    at.wrapping_mul(53) % 400,
                )
            })
            .collect();
        let kept = KeptUntil::of(&files, 2, LARGEST_FILE_END);

        for folder in 0..3 {
            for room in [0, 1, 7, 52, 199, 200, 399, 400, 5000, u64::MAX] {
                assert_eq!(
                    kept.in_folder(folder, room),
                    walked_whole(&files, folder, room),
                    "folder {folder} within room {room}"
                );
            }
        }
    }

    #[test]
    fn an_empty_file_does_not_extend_what_is_kept() {
        let files = [file(0, 10, 5), file(0, 900, 0), file(0, 1000, 20)];
        let kept = KeptUntil::of(&files, 1, LARGEST_FILE_END);

        assert_eq!(kept.in_folder(0, u64::MAX), 15);
    }
}

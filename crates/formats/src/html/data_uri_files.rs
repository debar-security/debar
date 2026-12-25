use debar_matching::PageStep;

use crate::html::view_work::ViewWork;

const FILE_START: &[u8] = b"From html-normalise\nContent-type: ";
const BASE64_MARK: &[u8] = b";base64";
const BASE64_ENCODING_LINE: &[u8] = b"Content-transfer-encoding: base64\n";

#[derive(Clone)]
pub struct DataUriFiles {
    bytes: Vec<u8>,
    ends: Vec<usize>,
    open: bool,
    opened: u64,
    work: ViewWork,
}

pub enum FileBytes<'b> {
    Ending(&'b [u8]),
    Continuing(&'b [u8]),
}

impl DataUriFiles {
    pub const fn new(work: ViewWork) -> Self {
        Self {
            bytes: Vec::new(),
            ends: Vec::new(),
            open: false,
            opened: 0,
            work,
        }
    }

    pub fn charged_to(&self, work: &ViewWork) -> Self {
        Self {
            work: work.clone(),
            ..self.clone()
        }
    }

    pub fn open(&mut self, media_type: &[u8]) {
        self.close();
        self.bytes.extend_from_slice(FILE_START);
        self.bytes.extend_from_slice(media_type);
        self.bytes.push(b'\n');
        if media_type
            .windows(BASE64_MARK.len())
            .any(|window| window == BASE64_MARK)
        {
            self.bytes.extend_from_slice(BASE64_ENCODING_LINE);
        }
        self.bytes.push(b'\n');
        self.open = true;
        self.opened = self.opened.saturating_add(1);
    }

    pub fn write(&mut self, byte: u8) {
        if self.open {
            self.bytes.push(byte);
        }
    }

    pub fn close(&mut self) {
        if std::mem::take(&mut self.open) {
            self.ends.push(self.bytes.len());
        }
    }

    pub const fn bytes_held(&self) -> usize {
        self.bytes
            .capacity()
            .saturating_add(self.ends.capacity().saturating_mul(size_of::<usize>()))
    }

    pub const fn bytes_a_place_holds(&self) -> usize {
        self.bytes
            .len()
            .saturating_add(self.ends.len().saturating_mul(size_of::<usize>()))
    }

    pub const fn opened(&self) -> u64 {
        self.opened
    }

    pub fn written(&self) -> impl Iterator<Item = FileBytes<'_>> {
        let mut from = 0;
        let ending = self.ends.iter().map(move |&end| {
            let bytes = self.bytes.get(from..end).unwrap_or_default();
            from = end;
            FileBytes::Ending(bytes)
        });
        let last_end = self.ends.last().copied().unwrap_or(0);
        let continuing = self
            .open
            .then(|| FileBytes::Continuing(self.bytes.get(last_end..).unwrap_or_default()));
        ending.chain(continuing)
    }

    pub fn give_back_its_buffers(&mut self) {
        self.bytes.shrink_to_fit();
        self.ends.shrink_to_fit();
    }

    pub fn let_go(&mut self) {
        self.work.take(PageStep::ViewByteWritten, self.bytes.len());
        self.bytes.clear();
        self.ends.clear();
    }
}

#[cfg(test)]
mod tests {
    use debar_matching::WorkMeter;

    use super::{DataUriFiles, FileBytes};
    use crate::html::view_work::ViewWork;

    fn no_files() -> DataUriFiles {
        DataUriFiles::new(ViewWork::charged_to(WorkMeter::unlimited()))
    }

    fn written(files: &DataUriFiles) -> Vec<(bool, Vec<u8>)> {
        files
            .written()
            .map(|bytes| match bytes {
                FileBytes::Ending(bytes) => (true, bytes.to_vec()),
                FileBytes::Continuing(bytes) => (false, bytes.to_vec()),
            })
            .collect()
    }

    #[test]
    fn a_file_starts_with_the_mail_header_naming_its_media_type() {
        let mut files = no_files();

        files.open(b"text/plain;base64");
        files.write(b'Q');
        files.close();
        files.open(b"");
        files.write(b'x');

        assert_eq!(
            written(&files),
            [
                (
                    true,
                    b"From html-normalise\nContent-type: text/plain;base64\n\
Content-transfer-encoding: base64\n\nQ"
                        .to_vec()
                ),
                (false, b"From html-normalise\nContent-type: \n\nx".to_vec()),
            ]
        );
        assert_eq!(files.opened(), 2);
    }

    #[test]
    fn bytes_let_go_of_leave_the_open_file_open() {
        let mut files = no_files();
        files.open(b"");
        files.let_go();

        files.write(b'y');
        files.close();

        assert_eq!(written(&files), [(true, b"y".to_vec())]);
    }
}

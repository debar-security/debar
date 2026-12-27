const SEPARATOR_IN_A_FOLDER: u8 = 0xff;
const HEXADECIMAL: [u8; 16] = *b"0123456789abcdef";

#[derive(Debug, Default)]
pub struct NameParts {
    folders: Vec<u8>,
    file: Vec<u8>,
}

impl NameParts {
    pub fn folder_follows(&mut self, folder: &[u8]) {
        for part in folder.split(|byte| matches!(*byte, SEPARATOR_IN_A_FOLDER | b'/' | b'\\')) {
            if matches!(part, b"" | b"." | b"..") {
                continue;
            }
            if !self.folders.is_empty() {
                self.folders.push(b'/');
            }
            escape_into(&mut self.folders, part);
        }
    }

    pub fn file_is(&mut self, file: &[u8]) {
        self.file.clear();
        escape_into(&mut self.file, file);
    }

    pub fn joined(mut self, name_in_the_base_header: &[u8]) -> Vec<u8> {
        if self.file.is_empty() {
            self.folder_follows(name_in_the_base_header);
        } else {
            if !self.folders.is_empty() {
                self.folders.push(b'/');
            }
            self.folders.append(&mut self.file);
        }
        self.folders
    }
}

fn escape_into(name: &mut Vec<u8>, bytes: &[u8]) {
    for byte in bytes {
        match byte {
            b'/' => name.push(b'_'),
            0x20..=0x7e => name.push(*byte),
            _ => {
                name.push(b'%');
                for digit in [byte >> 4, byte & 0xf] {
                    name.push(HEXADECIMAL.get(usize::from(digit)).copied().unwrap_or(b'0'));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::NameParts;

    fn joined(folders: &[&[u8]], file: &[u8], base: &[u8]) -> Vec<u8> {
        let mut parts = NameParts::default();
        for folder in folders {
            parts.folder_follows(folder);
        }
        parts.file_is(file);
        parts.joined(base)
    }

    #[test]
    fn folders_stand_before_the_file_and_a_folder_named_by_dots_or_by_nothing_is_left_out() {
        let folders: [&[u8]; 2] = [b"a\xffb\xff\xff", b"../c\\./d%\x00"];
        assert_eq!(
            joined(&folders, b"e/f\\g\xff", b"x"),
            b"a/b/c/d%%00/e_f\\g%ff"
        );
        assert_eq!(joined(&folders[..1], b"", b"/x\\y"), b"a/b/x/y");
        assert_eq!(joined(&[], b"..", b"x"), b"..");
        assert_eq!(joined(&[], b"", b"../"), b"");
    }
}

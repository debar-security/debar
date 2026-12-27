use debar_platform::input::{InputError, ObjectBytes as _};

use crate::encoded_lines::lines::{LineReader, Reading};
use crate::encoded_lines::uuencoded_block::{
    UuencodedLine, is_uuencode_begin, next_line_of_a_uuencoded_block, reached_the_end_line,
};
use crate::held_bytes::BoundedMemory;
use crate::object::Object;

pub fn end_of_the_blocks(text: &Object<'_>, _: &BoundedMemory) -> Result<Vec<u64>, InputError> {
    let mut reader = LineReader::new(text, 0, text.length(), Reading::Again);
    let mut last_end = None;
    while let Some(line) = reader.next_line()? {
        if line.text.trim_ascii().is_empty() {
            continue;
        }
        if !is_uuencode_begin(&line.text) || !passed_a_whole_block(&mut reader)? {
            break;
        }
        last_end = Some(reader.position());
    }
    Ok(last_end.into_iter().collect())
}

fn passed_a_whole_block(reader: &mut LineReader<'_>) -> Result<bool, InputError> {
    let mut out = Vec::new();
    loop {
        out.clear();
        if let UuencodedLine::EndsTheBlock(ended_by) =
            next_line_of_a_uuencoded_block(reader, &mut out)?
        {
            return reached_the_end_line(reader, ended_by);
        }
    }
}

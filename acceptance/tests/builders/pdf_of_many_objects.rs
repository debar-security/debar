use std::fmt::Write as _;

pub const OBJECTS_THE_REFERENCE_READS: usize = 64 * 1024;

pub struct Laid<'b> {
    pub first: Vec<(u32, Vec<u8>)>,
    pub between: usize,
    pub last: Vec<(u32, Vec<u8>)>,
    pub trailer: &'b str,
}

impl Laid<'_> {
    pub fn out(&self) -> Vec<u8> {
        let mut document = b"%PDF-1.5\n".to_vec();
        let mut add = |number: u32, object: &[u8]| {
            document.extend_from_slice(format!("{number} 0 obj\n").as_bytes());
            document.extend_from_slice(object);
            document.extend_from_slice(b"\nendobj\n");
        };
        for (number, object) in &self.first {
            add(*number, object);
        }
        for number in (1_000_000..).take(self.between) {
            add(number, b"<< /Quiet 1 >>");
        }
        for (number, object) in &self.last {
            add(*number, object);
        }
        document.extend_from_slice(format!("trailer\n<< {} >>\n%%EOF\n", self.trailer).as_bytes());
        document
    }
}

pub struct ObjectStream {
    pub first: usize,
    pub members: usize,
    pub text: Vec<u8>,
}

pub fn object_stream_ending_with(first_number: usize, quiet: usize, last: &[&str]) -> ObjectStream {
    let mut places = String::new();
    let mut members = String::new();
    let quiet_members = std::iter::repeat_n("<</Quiet 1>> ", quiet);
    for (number, member) in (first_number..).zip(quiet_members.chain(last.iter().copied())) {
        write!(places, "{number} {} ", members.len()).unwrap();
        members.push_str(member);
        members.push(' ');
    }
    ObjectStream {
        first: places.len(),
        members: quiet + last.len(),
        text: (places + &members).into_bytes(),
    }
}

pub const MAIL_MARKER: &[u8] = b"PLANTEDMARKER";
pub const STARTS_OF_MAIL: [&[u8]; 10] = [
    b"P I ",
    b"\xef\xbb\xbf",
    b"From ",
    b"From: ",
    b"Received: ",
    b"Subject: ",
    b"Date: ",
    b"To: ",
    b"Return-Path: ",
    b"Message-ID: ",
];

const HARMLESS: &[u8] = b"harmless words of the message";
const DEEPEST_NESTING: u32 = 5;
const MOST_CHILDREN: usize = 3;
const MOST_MAILBOX_MESSAGES: usize = 3;
const BASE64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const HEXADECIMAL: &[u8; 16] = b"0123456789ABCDEF";
const MULTIPART_SUBTYPES: [&str; 18] = [
    "mixed",
    "alternative",
    "related",
    "signed",
    "parallel",
    "digest",
    "report",
    "encrypted",
    "appledouble",
    "html",
    "plain",
    "enriched",
    "richtext",
    "fax-message",
    "x-bfile",
    "knowbot",
    "x-unknown",
    "form-data",
];
const MESSAGE_SUBTYPES: [&str; 5] = [
    "rfc822",
    "global",
    "news",
    "external-body; access-type=URL",
    "x-unknown",
];
const STATUS_SUBTYPES: [&str; 3] = [
    "delivery-status",
    "disposition-notification",
    "feedback-report",
];
const FILE_TYPES: [&str; 11] = [
    "",
    "text/plain",
    "text/html",
    "text/calendar; method=REQUEST",
    "application/octet-stream; name=a.bin",
    "application/pkcs7-signature; name=smime.p7s",
    "image/png",
    "audio/wav",
    "video/mp4",
    "x-unknown/unknown",
    "unknown/unknown",
];
const DISPOSITIONS: [&str; 7] = [
    "",
    "attachment; filename=a.bin",
    "inline",
    "form-data; name=a",
    "unknown",
    "attachment;\r\n filename=\"a b.bin\"",
    "inline; filename=a.txt",
];
const LINES_AFTER_THE_DATA: [&[u8]; 6] = [
    b"",
    b"Content-Transfer-Encoding: 8bit\r\nmore words\r\n",
    b"=ybegin line=128 size=1 name=b\r\nkk\r\n=yend size=1\r\n",
    b"=ybegin line=128 size=1 name=b\r\n",
    b"(This file must be converted with BinHex 4.0)\r\n",
    b"From: someone\r\nContent-Type: text/plain\r\n",
];
const LINES_BEFORE_THE_DATA: [&[u8]; 6] = [
    b"words\r\n\r\nFrom 14 March 2026 at 10:30 we moved.\r\nNote: words\r\n\r\n",
    b"words\r\n\r\nFrom someone@x Sat Jan  3 01:05:34 2026\r\nnote: words\r\n\r\n",
    b"words\r\n\r\nFrom someone\r\nContent-Type: text/plain\r\n\r\n",
    b"begin-base64 644 words\r\n",
    b"=ybegin line=1 name=words\r\n",
    b"begin 644 a.bin\r\nM:&%R\r\nM:&%R\r\n",
];
const FIRST_HEADERS: [&str; 7] = [
    "From: a@b.c\r\nSubject: words\r\n",
    "Received: from a by b\r\n",
    "Subject: words\r\n",
    "Date: Tue, 22 Dec 2026 10:00:00 +0000\r\nFrom: a@b.c\r\n",
    "To: a@b.c\r\n",
    "Return-Path: <a@b.c>\r\nMIME-Version: 1.0\r\n",
    "Message-ID: <1@b.c>\r\nFrom: \"a\" <a@b.c>\r\n",
];
const DELIMITERS_AS_WRITTEN: [(&str, &str); 8] = [
    ("--", "\t"),
    ("--", "  "),
    ("--", " \t "),
    ("--", " (a comment)"),
    ("--", "junk"),
    (" --", ""),
    ("----", ""),
    ("--", "\0"),
];
const UUENCODED_STARTS: [&[u8]; 6] = [
    b"Begin 644 a.bin",
    b"begin 0644 a.bin",
    b"begin 44 a.bin",
    b"begin  644 a.bin",
    b"begin 644 ",
    b"BEGIN 644 a b",
];
const SECOND_TYPES: [&str; 5] = [
    "text/plain",
    "application/octet-stream",
    "text/html; charset=utf-8",
    "multipart/mixed; boundary=another",
    "multipart/alternative",
];
const LINE_ENDS: [&[u8]; 5] = [b"\r\n", b"\n", b"\n\r", b"\r", b"\r\r\n"];
const FIRST_INNER_HEADERS: [&str; 3] = [
    "X-First: words\r\nFrom: a@b.c\r\n",
    "MIME-Version: 1.0\r\nFrom: a@b.c\r\n",
    "",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MailShape {
    WellFormed,
    AnyDamage,
}

struct Choices<'i> {
    shape: MailShape,
    input: std::slice::Iter<'i, u8>,
    leaves: usize,
    planted_leaf: usize,
    boundaries: usize,
}

impl Choices<'_> {
    fn below(&mut self, count: usize) -> usize {
        self.input
            .next()
            .and_then(|byte| usize::from(*byte).checked_rem(count))
            .unwrap_or(0)
    }

    fn one_of<T: Copy + Default>(&mut self, choices: &[T]) -> T {
        let chosen = self.below(choices.len());
        choices.get(chosen).copied().unwrap_or_default()
    }

    fn once_in(&mut self, count: usize) -> bool {
        self.below(count).saturating_add(1) == count
    }

    fn damaged_once_in(&mut self, count: usize) -> bool {
        self.once_in(count) && self.shape == MailShape::AnyDamage
    }

    fn next_leaf_is_planted(&mut self) -> bool {
        let planted = self.leaves == self.planted_leaf;
        self.leaves = self.leaves.saturating_add(1);
        planted
    }

    fn boundary(&mut self, around: &str) -> String {
        self.boundaries = self.boundaries.saturating_add(1);
        if !around.is_empty() && self.damaged_once_in(4) {
            return format!("{around}{}", self.one_of(&["1", "--1", "-", "_x"]));
        }
        format!("=_boundary_{}_", self.boundaries)
    }

    fn delimiter(&mut self, boundary: &str) -> String {
        if !self.damaged_once_in(3) {
            return format!("--{boundary}\r\n");
        }
        if self.once_in(6) {
            return format!("--{}\r\n", boundary.to_ascii_uppercase());
        }
        let (before, after) = self.one_of(&DELIMITERS_AS_WRITTEN);
        format!("{before}{boundary}{after}\r\n")
    }

    fn header(&mut self, name: &str, value: &str) -> String {
        if !self.damaged_once_in(6) {
            return format!("{name}: {value}\r\n");
        }
        match self.below(6) {
            0 => format!("{name} : {value}\r\n"),
            1 => format!("{name}:\r\n {value}\r\n"),
            2 => format!("{name}:\t{value} (a comment)\r\n"),
            3 => format!("{}:{value}\r\n", name.to_ascii_uppercase()),
            4 => format!("X-Other: words\r\n{name}: {value}\r\nX-Last: words\r\n"),
            _ => format!("{name}: {value}\r\n \r\n").replace("\r\n \r\n", " \r\n"),
        }
    }
}

struct Entity {
    headers: String,
    body: Vec<u8>,
}

#[must_use]
pub fn mail_message_with_a_marker_from(shape: MailShape, input: &[u8]) -> Option<Vec<u8>> {
    let mut choices = Choices {
        shape,
        input: input.iter(),
        leaves: 0,
        planted_leaf: 0,
        boundaries: 0,
    };
    choices.planted_leaf = choices.below(6);
    let messages = if choices.once_in(4) {
        choices.below(MOST_MAILBOX_MESSAGES).saturating_add(1)
    } else {
        0
    };
    let line_ends = if choices.shape == MailShape::AnyDamage {
        choices.one_of(&LINE_ENDS)
    } else {
        choices.one_of(&[&b"\r\n"[..], b"\n"])
    };
    let mut file = Vec::new();
    for _ in 0..messages {
        file.extend_from_slice(b"From someone@x Sat Jan  3 01:05:34 2026\r\n");
        file.extend(message(&mut choices, 0, "", &FIRST_HEADERS));
        file.extend_from_slice(b"\r\n");
    }
    if messages == 0 {
        file = message(&mut choices, 0, "", &FIRST_HEADERS);
    }
    let file = with_line_ends(&file, line_ends);
    let planted = choices.leaves > choices.planted_leaf;
    let hidden = !file
        .windows(MAIL_MARKER.len())
        .any(|window| window == MAIL_MARKER);
    (planted && hidden).then_some(file)
}

fn with_line_ends(file: &[u8], line_ends: &[u8]) -> Vec<u8> {
    let mut written = Vec::with_capacity(file.len());
    for line in file.split_inclusive(|byte| *byte == b'\n') {
        match line.strip_suffix(b"\r\n") {
            Some(text) => {
                written.extend_from_slice(text);
                written.extend_from_slice(line_ends);
            }
            None => written.extend_from_slice(line),
        }
    }
    written
}

fn message(choices: &mut Choices<'_>, depth: u32, around: &str, first_headers: &[&str]) -> Vec<u8> {
    let mut bytes = choices.one_of(first_headers).as_bytes().to_vec();
    bytes.extend(entity(choices, depth, around).written(choices));
    bytes
}

fn entity(choices: &mut Choices<'_>, depth: u32, around: &str) -> Entity {
    let kind = if depth < DEEPEST_NESTING {
        choices.below(8)
    } else {
        0
    };
    match kind {
        3 | 4 => multipart(choices, depth, around),
        5 => attached_message(choices, depth, around),
        6 => status(choices),
        _ => file(choices),
    }
}

fn multipart(choices: &mut Choices<'_>, depth: u32, around: &str) -> Entity {
    let boundary = choices.boundary(around);
    let subtype = match (choices.shape, choices.one_of(&MULTIPART_SUBTYPES)) {
        (MailShape::WellFormed, "encrypted") => "mixed",
        (_, subtype) => subtype,
    };
    let stated = match choices.below(4) {
        _ if choices.damaged_once_in(24) => String::new(),
        _ if choices.damaged_once_in(24) => "; boundary=another".to_owned(),
        0 => format!(";\r\n\tboundary=\"{boundary}\";\r\n\ttype=\"text/html\""),
        1 if choices.damaged_once_in(3) => format!("; boundary=another; boundary=\"{boundary}\""),
        2 if choices.damaged_once_in(3) => format!("; boundary*0=\"\"; boundary*1=\"{boundary}\""),
        3 if choices.damaged_once_in(3) => format!("; boundary*=us-ascii''{boundary}"),
        _ => format!("; boundary=\"{boundary}\""),
    };
    let mut body = Vec::new();
    if choices.once_in(2) {
        body.extend_from_slice(b"This is a multi-part message in MIME format.\r\n");
    }
    for _ in 0..choices.below(MOST_CHILDREN).saturating_add(1) {
        body.extend_from_slice(choices.delimiter(&boundary).as_bytes());
        body.extend(entity(choices, depth.saturating_add(1), &boundary).written(choices));
    }
    if !choices.damaged_once_in(4) {
        body.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
    }
    let mut headers = choices.header("Content-Type", &format!("multipart/{subtype}{stated}"));
    if choices.damaged_once_in(5) {
        let second_type = choices.one_of(&SECOND_TYPES);
        let second = choices.header("Content-Type", second_type);
        headers = if choices.once_in(2) {
            format!("{second}{headers}")
        } else {
            format!("{headers}{second}")
        };
    }
    Entity { headers, body }
}

fn attached_message(choices: &mut Choices<'_>, depth: u32, around: &str) -> Entity {
    let subtype = if choices.damaged_once_in(12) {
        "partial; id=a; number=1; total=2"
    } else {
        choices.one_of(&MESSAGE_SUBTYPES)
    };
    let first_headers = if choices.once_in(3) {
        &FIRST_INNER_HEADERS[..]
    } else {
        &FIRST_HEADERS[..]
    };
    let inner = message(choices, depth.saturating_add(1), around, first_headers);
    let headers = format!("Content-Type: message/{subtype}\r\n");
    if choices.once_in(4) {
        Entity {
            headers: format!("{headers}Content-Transfer-Encoding: base64\r\n"),
            body: base64(&inner),
        }
    } else {
        Entity {
            headers,
            body: inner,
        }
    }
}

fn content(choices: &mut Choices<'_>) -> Vec<u8> {
    if choices.next_leaf_is_planted() {
        [HARMLESS, b" ", MAIL_MARKER, b" ", HARMLESS].concat()
    } else {
        HARMLESS.to_vec()
    }
}

fn status(choices: &mut Choices<'_>) -> Entity {
    let subtype = choices.one_of(&STATUS_SUBTYPES);
    let content = content(choices);
    let encoded = if choices.once_in(2) {
        uuencoded(&content)
    } else {
        yenc(&content)
    };
    Entity {
        headers: format!("Content-Type: message/{subtype}\r\n"),
        body: [b"Reporting-MTA: dns; b.c\r\n\r\n", encoded.as_slice()].concat(),
    }
}

fn file(choices: &mut Choices<'_>) -> Entity {
    let content = content(choices);
    let mut headers = String::new();
    let content_type = choices.one_of(&FILE_TYPES);
    if !content_type.is_empty() {
        headers.push_str(&choices.header("Content-Type", content_type));
    }
    let (encoding, mut body) = match choices.below(6) {
        0 if choices.damaged_once_in(3) => ("base64", [base64(b"ab"), base64(&content)].concat()),
        0 | 1 => ("base64", base64(&content)),
        2 if choices.damaged_once_in(3) => (
            "quoted-printable",
            with_blanks_after_soft_breaks(&quoted_printable(&content)),
        ),
        2 if choices.damaged_once_in(3) => (
            "quoted-printable",
            quoted_printable_on_a_long_line(&content, choices.below(80)),
        ),
        2 => ("quoted-printable", quoted_printable(&content)),
        3 if choices.damaged_once_in(3) => (
            "",
            choices
                .one_of(&UUENCODED_STARTS)
                .iter()
                .chain(b"\r\n")
                .copied()
                .chain(
                    uuencoded(&content)
                        .into_iter()
                        .skip_while(|byte| *byte != b'\n')
                        .skip(1),
                )
                .collect(),
        ),
        3 => ("7bit", uuencoded(&content)),
        4 => ("", yenc(&content)),
        _ => ("BASE64 ", base64(&content)),
    };
    if !encoding.is_empty() {
        headers.push_str(&choices.header("Content-Transfer-Encoding", encoding));
    }
    let disposition = choices.one_of(&DISPOSITIONS);
    if !disposition.is_empty() {
        headers.push_str(&choices.header("Content-Disposition", disposition));
    }
    let is_base64 = encoding.trim_end().eq_ignore_ascii_case("base64");
    if !is_base64 && choices.damaged_once_in(4) {
        body = [choices.one_of(&LINES_BEFORE_THE_DATA), &body].concat();
    }
    if choices.damaged_once_in(4) {
        body.extend_from_slice(choices.one_of(&LINES_AFTER_THE_DATA));
    }
    Entity { headers, body }
}

impl Entity {
    fn written(self, choices: &mut Choices<'_>) -> Vec<u8> {
        let mut bytes = self.headers.into_bytes();
        let states_nothing = bytes.is_empty();
        let leaves_out_the_blank_line = choices.damaged_once_in(16);
        if choices.damaged_once_in(16) && !states_nothing {
            bytes.truncate(bytes.len().saturating_sub(2));
            bytes.extend_from_slice(b";\r\n");
        }
        if states_nothing || !leaves_out_the_blank_line {
            bytes.extend_from_slice(b"\r\n");
        }
        bytes.extend(self.body);
        bytes
    }
}

pub fn base64(content: &[u8]) -> Vec<u8> {
    let mut lines = Vec::new();
    for line in content.chunks(57) {
        for group in line.chunks(3) {
            let [first, second, third] =
                [0, 1, 2].map(|index| u32::from(group.get(index).copied().unwrap_or(0)));
            let joined = (first << 16) | (second << 8) | third;
            for (index, shift) in [18u32, 12, 6, 0].into_iter().enumerate() {
                let value = usize::try_from((joined >> shift) & 0x3f).unwrap_or(0);
                let digit = BASE64.get(value).copied().unwrap_or(b'A');
                lines.push(if index > group.len() { b'=' } else { digit });
            }
        }
        lines.extend_from_slice(b"\r\n");
    }
    lines
}

pub fn quoted_printable(content: &[u8]) -> Vec<u8> {
    let mut lines = Vec::new();
    for line in content.chunks(24) {
        for byte in line {
            lines.push(b'=');
            for nibble in [byte >> 4, byte & 0xf] {
                lines.push(
                    HEXADECIMAL
                        .get(usize::from(nibble))
                        .copied()
                        .unwrap_or(b'0'),
                );
            }
        }
        lines.extend_from_slice(b"=\r\n");
    }
    lines.extend_from_slice(b"\r\n");
    lines
}

fn quoted_printable_on_a_long_line(content: &[u8], fewer: usize) -> Vec<u8> {
    const LONGEST_LINE_READ_AT_ONCE: usize = 999;
    let encoded: Vec<u8> = quoted_printable(content)
        .split(|byte| *byte == b'\n')
        .flat_map(|line| line.strip_suffix(b"=\r").unwrap_or_default())
        .copied()
        .collect();
    let before = vec![b'a'; LONGEST_LINE_READ_AT_ONCE.saturating_sub(fewer)];
    [before.as_slice(), &encoded, b"\r\n"].concat()
}

pub fn uuencoded(content: &[u8]) -> Vec<u8> {
    let digit = |value: u32| match u8::try_from(value & 0x3f).unwrap_or(0) {
        0 => b'`',
        value => value.saturating_add(b' '),
    };
    let mut lines = b"begin 644 a.bin\r\n".to_vec();
    for line in content.chunks(45) {
        lines.push(digit(u32::try_from(line.len()).unwrap_or(0)));
        for group in line.chunks(3) {
            let [first, second, third] =
                [0, 1, 2].map(|index| u32::from(group.get(index).copied().unwrap_or(0)));
            let joined = (first << 16) | (second << 8) | third;
            lines.extend([18u32, 12, 6, 0].map(|shift| digit(joined >> shift)));
        }
        lines.extend_from_slice(b"\r\n");
    }
    lines.extend_from_slice(b"`\r\nend\r\n");
    lines
}

pub fn yenc(content: &[u8]) -> Vec<u8> {
    let mut lines = b"=ybegin line=128 size=71 name=a.bin\r\n".to_vec();
    for byte in content {
        let shifted = byte.wrapping_add(42);
        if matches!(shifted, 0 | b'\n' | b'\r' | b'=') {
            lines.push(b'=');
            lines.push(shifted.wrapping_add(64));
        } else {
            lines.push(shifted);
        }
    }
    lines.extend_from_slice(b"\r\n=yend size=71\r\n");
    lines
}

fn with_blanks_after_soft_breaks(lines: &[u8]) -> Vec<u8> {
    let mut written = Vec::with_capacity(lines.len());
    for line in lines.split_inclusive(|byte| *byte == b'\n') {
        match line.strip_suffix(b"=\r\n") {
            Some(text) => {
                written.extend_from_slice(text);
                written.extend_from_slice(b"= \t\r\n");
            }
            None => written.extend_from_slice(line),
        }
    }
    written
}

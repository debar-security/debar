use acceptance::zip_archive::deflate;

pub const STREAMED: u16 = 0x0008;
pub const ENCRYPTED: u16 = 0x0001;
pub const NO_MEANING: u16 = 0x8000;
pub const TOLD_ELSEWHERE: u32 = u32::MAX;

#[derive(Clone)]
pub struct Header {
    pub mark: [u8; 4],
    pub version: u16,
    pub flags: u16,
    pub method: u16,
    pub compressed: u32,
    pub real: u32,
    pub name: Vec<u8>,
    pub extra: Vec<u8>,
}

#[derive(Clone)]
pub struct AnyMember {
    pub local: Header,
    pub listed: Header,
    pub is_listed: bool,
    pub listed_at: Option<u32>,
    pub listed_volume: u16,
    pub listed_comment: Vec<u8>,
    pub data: Vec<u8>,
    pub then: Vec<u8>,
}

impl AnyMember {
    fn holding(name: &str, method: u16, data: Vec<u8>, real: usize) -> Self {
        let header = |mark| Header {
            mark,
            version: 20,
            flags: 0,
            method,
            compressed: length(&data),
            real: u32::try_from(real).unwrap(),
            name: name.as_bytes().to_vec(),
            extra: Vec::new(),
        };
        Self {
            local: header(*b"PK\x03\x04"),
            listed: header(*b"PK\x01\x02"),
            is_listed: true,
            listed_at: None,
            listed_volume: 0,
            listed_comment: Vec::new(),
            data,
            then: Vec::new(),
        }
    }

    pub fn deflated(name: &str, text: &[u8]) -> Self {
        Self::holding(name, 8, deflate(text), text.len())
    }

    pub fn stored(name: &str, text: &[u8]) -> Self {
        Self::holding(name, 0, text.to_vec(), text.len())
    }

    pub fn whose(mut self, change: impl FnOnce(&mut Self)) -> Self {
        change(&mut self);
        self
    }

    pub fn of_no_known_version_or_flags(self) -> Self {
        self.streamed(b"PK\x07\x08").whose(|member| {
            member.local.version = u16::MAX;
            member.local.flags |= NO_MEANING;
        })
    }

    pub fn streamed(mut self, descriptor_mark: &[u8]) -> Self {
        let sizes = [self.local.compressed, self.local.real];
        (self.local.compressed, self.local.real) = (0, 0);
        self.local.flags |= STREAMED;
        self.listed.flags |= STREAMED;
        self.then = [
            descriptor_mark,
            &[1, 2, 3, 4],
            &sizes[0].to_le_bytes(),
            &sizes[1].to_le_bytes(),
        ]
        .concat();
        self
    }

    pub fn followed_by(mut self, more: &[u8]) -> Self {
        self.then.extend_from_slice(more);
        self
    }

    pub fn unlisted(mut self) -> Self {
        self.is_listed = false;
        self
    }

    pub fn local_record(&self) -> Vec<u8> {
        let header = &self.local;
        [
            &header.mark[..],
            &fields_of(header),
            &header.name,
            &header.extra,
            &self.data,
            &self.then,
        ]
        .concat()
    }

    pub fn central_record(&self, local_header_at: usize) -> Vec<u8> {
        let header = &self.listed;
        let at = self
            .listed_at
            .unwrap_or_else(|| u32::try_from(local_header_at).unwrap());
        [
            &header.mark[..],
            &[20, 0],
            &fields_of(header),
            &short(&self.listed_comment),
            &self.listed_volume.to_le_bytes(),
            &[0; 6],
            &at.to_le_bytes(),
            &header.name,
            &header.extra,
            &self.listed_comment,
        ]
        .concat()
    }
}

fn fields_of(header: &Header) -> Vec<u8> {
    let mut fields = Vec::new();
    for value in [header.version, header.flags, header.method, 0, 0x21] {
        fields.extend_from_slice(&value.to_le_bytes());
    }
    for value in [0x0403_0201, header.compressed, header.real] {
        fields.extend_from_slice(&value.to_le_bytes());
    }
    fields.extend_from_slice(&short(&header.name));
    fields.extend_from_slice(&short(&header.extra));
    fields
}

fn short(bytes: &[u8]) -> [u8; 2] {
    u16::try_from(bytes.len()).unwrap().to_le_bytes()
}

fn length(bytes: &[u8]) -> u32 {
    u32::try_from(bytes.len()).unwrap()
}

pub fn end_of(entries: u16, directory: usize, directory_at: usize, comment: &[u8]) -> Vec<u8> {
    [
        &b"PK\x05\x06\0\0\0\0"[..],
        &entries.to_le_bytes(),
        &entries.to_le_bytes(),
        &u32::try_from(directory).unwrap().to_le_bytes(),
        &u32::try_from(directory_at).unwrap().to_le_bytes(),
        &short(comment),
        comment,
    ]
    .concat()
}

pub fn zip64_ends(entries: u64, directory: usize, directory_at: usize, at: usize) -> Vec<u8> {
    let wide = |value: usize| u64::try_from(value).unwrap().to_le_bytes();
    [
        &b"PK\x06\x06"[..],
        &wide(44),
        &[45, 0, 45, 0],
        &[0; 8],
        &entries.to_le_bytes(),
        &entries.to_le_bytes(),
        &wide(directory),
        &wide(directory_at),
        b"PK\x06\x07",
        &[0; 4],
        &wide(at),
        &[1, 0, 0, 0],
        b"PK\x05\x06\0\0\0\0",
        &[0xff; 12],
        &[0; 2],
    ]
    .concat()
}

pub struct Laid {
    pub members: Vec<u8>,
    pub directory: Vec<u8>,
    pub entries: u16,
}

pub fn laid_out(members: &[AnyMember]) -> Laid {
    let mut laid = Laid {
        members: Vec::new(),
        directory: Vec::new(),
        entries: 0,
    };
    for member in members {
        if member.is_listed {
            laid.directory
                .extend_from_slice(&member.central_record(laid.members.len()));
            laid.entries += 1;
        }
        laid.members.extend_from_slice(&member.local_record());
    }
    laid
}

impl Laid {
    pub fn ended(&self, comment: &[u8]) -> Vec<u8> {
        let end = end_of(
            self.entries,
            self.directory.len(),
            self.members.len(),
            comment,
        );
        [&self.members[..], &self.directory, &end].concat()
    }
}

pub fn archive_of(members: &[AnyMember]) -> Vec<u8> {
    laid_out(members).ended(b"")
}

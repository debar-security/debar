use std::ops::Range;

pub const SECTOR: usize = 512;
const SECTORS_OF_THE_DISK: Range<usize> = 492..500;
pub const TRAILER_BYTES: usize = 512;
const TABLE_HEADER_BYTES: usize = 204;
const TABLE_CHECKSUM_AT: usize = 64;
const CHECKSUM_OF_TABLES_AT: usize = 352;
const CRC32: u32 = 2;
const BASE64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const LONGEST_ADC_LITERAL: usize = 128;
const LONGEST_ADC_PHRASE: usize = 67;
const SHORTEST_ADC_PHRASE: usize = 4;
const LINE_OF_BASE64: usize = 44;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Holding {
    Zeros,
    Stored,
    Ignored,
    Adc,
    Zlib,
    Bzip2,
    Lzfse,
    Lzma,
    Comment,
    Terminator,
    Other(u32),
}

impl Holding {
    #[must_use]
    pub const fn number(self) -> u32 {
        match self {
            Self::Zeros => 0,
            Self::Stored => 1,
            Self::Ignored => 2,
            Self::Adc => 0x8000_0004,
            Self::Zlib => 0x8000_0005,
            Self::Bzip2 => 0x8000_0006,
            Self::Lzfse => 0x8000_0007,
            Self::Lzma => 0x8000_0008,
            Self::Comment => 0x7fff_fffe,
            Self::Terminator => 0xffff_ffff,
            Self::Other(number) => number,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Run {
    pub holding: Holding,
    pub first_sector: u64,
    pub sectors: u64,
    pub packed: Vec<u8>,
}

#[derive(Debug, Clone, Default)]
pub struct Partition {
    pub name: String,
    pub runs: Vec<Run>,
    pub checksum: Option<u32>,
    pub first_sector: Option<u64>,
}

impl Partition {
    #[must_use]
    pub fn named(name: &str) -> Self {
        Self {
            name: name.to_owned(),
            runs: Vec::new(),
            checksum: None,
            first_sector: None,
        }
    }

    #[must_use]
    pub const fn summing_to(mut self, checksum: u32) -> Self {
        self.checksum = Some(checksum);
        self
    }

    #[must_use]
    pub fn followed_by(mut self, holding: Holding, sectors: usize, packed: Vec<u8>) -> Self {
        let first_sector = self
            .runs
            .last()
            .map_or(0, |run| run.first_sector.saturating_add(run.sectors));
        self.runs.push(Run {
            holding,
            first_sector,
            sectors: wide(sectors),
            packed,
        });
        self
    }

    #[must_use]
    pub fn terminated(self) -> Self {
        self.followed_by(Holding::Terminator, 0, Vec::new())
    }
}

pub struct Written {
    pub bytes: Vec<u8>,
    pub property_list: Range<usize>,
    pub runs: Vec<Vec<Range<usize>>>,
}

#[derive(Debug, Clone, Default)]
pub struct DiskImage {
    pub partitions: Vec<Partition>,
    pub before_the_first_run: Vec<u8>,
    pub other_resources: Vec<(String, Vec<u8>)>,
    pub data_in_every_table: u64,
    pub data_fork_starts_at: usize,
    pub in_a_resource_fork_too: bool,
    pub resources_of_the_fork: Vec<(String, Vec<u8>)>,
    pub after_the_list: Vec<u8>,
    pub before_the_list: Vec<u8>,
    pub without_a_property_list: bool,
    pub segments: u32,
    pub sectors_of_the_disk: u64,
}

impl DiskImage {
    #[must_use]
    pub fn of(partitions: Vec<Partition>) -> Self {
        Self {
            partitions,
            segments: 1,
            ..Self::default()
        }
    }
}

#[must_use]
pub fn apple_disk_image(image: &DiskImage) -> Written {
    let mut bytes = image.before_the_first_run.clone();
    let mut runs = Vec::new();
    let mut tables = Vec::new();
    let mut next_sector = 0u64;
    for partition in &image.partitions {
        let mut places = Vec::new();
        for run in &partition.runs {
            let start = bytes.len();
            bytes.extend_from_slice(&run.packed);
            places.push(start..bytes.len());
        }
        let first_sector = partition.first_sector.unwrap_or(next_sector);
        next_sector = partition.runs.iter().fold(first_sector, |end, run| {
            end.max(
                first_sector
                    .wrapping_add(run.first_sector)
                    .wrapping_add(run.sectors),
            )
        });
        tables.push(block_table(
            partition,
            first_sector,
            &places,
            image.data_in_every_table,
            image.data_fork_starts_at,
        ));
        runs.push(places);
    }
    let data_fork = bytes.len();
    bytes.extend_from_slice(&image.before_the_list);
    let named: Vec<(&str, &[u8])> = image
        .partitions
        .iter()
        .zip(&tables)
        .map(|(partition, table)| (partition.name.as_str(), table.as_slice()))
        .collect();
    let list_at = bytes.len();
    if !image.without_a_property_list {
        bytes.extend_from_slice(property_list(&named, &image.other_resources).as_bytes());
    }
    let property_list = list_at..bytes.len();
    bytes.extend_from_slice(&image.after_the_list);
    let fork_at = bytes.len();
    if image.in_a_resource_fork_too {
        let resources: Vec<(&str, &[u8])> = tables
            .iter()
            .map(|table| ("blkx", table.as_slice()))
            .chain(
                image
                    .resources_of_the_fork
                    .iter()
                    .map(|(kind, data)| (kind.as_str(), data.as_slice())),
            )
            .collect();
        bytes.extend_from_slice(&resource_fork(&resources));
    }
    let resource_fork = fork_at..bytes.len();
    let checksums: Option<Vec<u8>> = image
        .partitions
        .iter()
        .map(|partition| partition.checksum)
        .try_fold(Vec::new(), |mut sums, checksum| {
            sums.extend_from_slice(&checksum?.to_be_bytes());
            Some(sums)
        });
    let mut trailer = trailer(
        checksums.as_deref(),
        image.data_fork_starts_at..data_fork,
        &property_list,
        &resource_fork,
        image.segments,
    );
    if let Some(field) = trailer.get_mut(SECTORS_OF_THE_DISK) {
        field.copy_from_slice(&image.sectors_of_the_disk.to_be_bytes());
    }
    bytes.extend_from_slice(&trailer);
    Written {
        bytes,
        property_list,
        runs,
    }
}

#[must_use]
pub fn block_table(
    partition: &Partition,
    first_sector: u64,
    places: &[Range<usize>],
    data_at: u64,
    fork_at: usize,
) -> Vec<u8> {
    let sectors = partition
        .runs
        .iter()
        .fold(0u64, |sum, run| sum.wrapping_add(run.sectors));
    let mut table = Vec::new();
    table.extend_from_slice(b"mish");
    table.extend_from_slice(&1u32.to_be_bytes());
    table.extend_from_slice(&first_sector.to_be_bytes());
    table.extend_from_slice(&sectors.to_be_bytes());
    table.extend_from_slice(&data_at.to_be_bytes());
    if let Some(checksum) = partition.checksum {
        table.resize(TABLE_CHECKSUM_AT, 0);
        table.extend_from_slice(&checksum_field(checksum));
    }
    table.resize(TABLE_HEADER_BYTES.saturating_sub(4), 0);
    table.extend_from_slice(&narrow(partition.runs.len()).to_be_bytes());
    for (run, place) in partition.runs.iter().zip(places) {
        table.extend_from_slice(&run.holding.number().to_be_bytes());
        table.extend_from_slice(&0u32.to_be_bytes());
        for field in [
            run.first_sector,
            run.sectors,
            wide(place.start)
                .wrapping_sub(wide(fork_at))
                .wrapping_sub(data_at),
            wide(place.len()),
        ] {
            table.extend_from_slice(&field.to_be_bytes());
        }
    }
    table
}

#[must_use]
pub fn property_list(tables: &[(&str, &[u8])], others: &[(String, Vec<u8>)]) -> String {
    let mut list = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \
         \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
         <plist version=\"1.0\">\n<dict>\n\t<key>resource-fork</key>\n\t<dict>\n\
         \t\t<key>blkx</key>\n\t\t<array>\n",
    );
    for (name, table) in tables {
        list.push_str(&resource(name, table));
    }
    list.push_str("\t\t</array>\n");
    for (kind, data) in others {
        list.push_str("\t\t<key>");
        list.push_str(kind);
        list.push_str("</key>\n\t\t<array>\n");
        list.push_str(&resource("", data));
        list.push_str("\t\t</array>\n");
    }
    list.push_str("\t</dict>\n</dict>\n</plist>\n");
    list
}

fn resource(name: &str, data: &[u8]) -> String {
    let mut text = format!(
        "\t\t\t<dict>\n\t\t\t\t<key>Attributes</key>\n\t\t\t\t<string>0x0050</string>\n\
         \t\t\t\t<key>CFName</key>\n\t\t\t\t<string>{name}</string>\n\
         \t\t\t\t<key>Data</key>\n\t\t\t\t<data>\n"
    );
    for line in base64(data).as_bytes().chunks(LINE_OF_BASE64) {
        text.push_str("\t\t\t\t");
        text.extend(line.iter().copied().map(char::from));
        text.push('\n');
    }
    text.push_str("\t\t\t\t</data>\n\t\t\t</dict>\n");
    text
}

#[must_use]
pub fn base64(bytes: &[u8]) -> String {
    let mut text = String::new();
    for group in bytes.chunks(3) {
        let at = |index: usize| u32::from(group.get(index).copied().unwrap_or(0));
        let bits = (at(0) << 16) | (at(1) << 8) | at(2);
        for symbol in 0..4usize {
            if symbol > group.len() {
                text.push('=');
                continue;
            }
            let shift = 18u32.saturating_sub(narrow(symbol).saturating_mul(6));
            let index = usize::try_from(bits.wrapping_shr(shift) & 63).unwrap_or(0);
            text.push(char::from(BASE64.get(index).copied().unwrap_or(b'A')));
        }
    }
    text
}

fn resource_fork(resources: &[(&str, &[u8])]) -> Vec<u8> {
    const HEADER: usize = 256;
    const MAP_HEADER: usize = 28;
    let mut data = Vec::new();
    let mut references = Vec::new();
    let mut kinds: Vec<(&str, usize, usize)> = Vec::new();
    for (kind, resource) in resources {
        let at = data.len();
        data.extend_from_slice(&narrow(resource.len()).to_be_bytes());
        data.extend_from_slice(resource);
        match kinds.last_mut() {
            Some((last, _, count)) if last == kind => *count = count.saturating_add(1),
            _ => kinds.push((kind, references.len(), 1)),
        }
        references.extend_from_slice(&[0, 0, 0xff, 0xff]);
        references.extend_from_slice(&narrow(at).to_be_bytes());
        references.extend_from_slice(&0u32.to_be_bytes());
    }
    let short = |number: usize| u16::try_from(number).unwrap_or(u16::MAX).to_be_bytes();
    let types = kinds.len().saturating_mul(8).saturating_add(2);
    let mut map = vec![0u8; MAP_HEADER.saturating_sub(4)];
    map.extend_from_slice(&short(MAP_HEADER));
    map.extend_from_slice(&short(
        MAP_HEADER
            .saturating_add(types)
            .saturating_add(references.len()),
    ));
    map.extend_from_slice(&short(kinds.len().saturating_sub(1)));
    for (kind, first, count) in kinds {
        map.extend_from_slice(kind.as_bytes());
        map.extend_from_slice(&short(count.saturating_sub(1)));
        map.extend_from_slice(&short(types.saturating_add(first)));
    }
    map.extend_from_slice(&references);
    let mut fork = Vec::new();
    for field in [
        HEADER,
        HEADER.saturating_add(data.len()),
        data.len(),
        map.len(),
    ] {
        fork.extend_from_slice(&narrow(field).to_be_bytes());
    }
    fork.resize(HEADER, 0);
    fork.extend_from_slice(&data);
    fork.extend_from_slice(&map);
    fork
}

fn checksum_field(checksum: u32) -> Vec<u8> {
    [CRC32, 32, checksum]
        .into_iter()
        .flat_map(u32::to_be_bytes)
        .collect()
}

fn trailer(
    checksums_of_tables: Option<&[u8]>,
    data_fork: Range<usize>,
    property_list: &Range<usize>,
    resource_fork: &Range<usize>,
    segments: u32,
) -> Vec<u8> {
    let mut trailer = Vec::new();
    trailer.extend_from_slice(b"koly");
    for field in [4u32, 512, 1] {
        trailer.extend_from_slice(&field.to_be_bytes());
    }
    let resource_fork_at = if resource_fork.is_empty() {
        0
    } else {
        resource_fork.start
    };
    for field in [
        0,
        data_fork.start,
        data_fork.len(),
        resource_fork_at,
        resource_fork.len(),
    ] {
        trailer.extend_from_slice(&wide(field).to_be_bytes());
    }
    trailer.extend_from_slice(&1u32.to_be_bytes());
    trailer.extend_from_slice(&segments.to_be_bytes());
    trailer.resize(216, 0);
    let list_at = if property_list.is_empty() {
        0
    } else {
        property_list.start
    };
    for field in [list_at, property_list.len()] {
        trailer.extend_from_slice(&wide(field).to_be_bytes());
    }
    if let Some(checksums) = checksums_of_tables {
        let mut sum = flate2::Crc::new();
        sum.update(checksums);
        trailer.resize(CHECKSUM_OF_TABLES_AT, 0);
        trailer.extend_from_slice(&checksum_field(sum.sum()));
    }
    trailer.resize(TRAILER_BYTES, 0);
    trailer
}

#[must_use]
pub fn adc_run(contents: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut literal_from = 0usize;
    let mut at = 0usize;
    while at < contents.len() {
        let (distance, length) = longest_phrase(contents, at);
        if length < SHORTEST_ADC_PHRASE {
            at = at.saturating_add(1);
            continue;
        }
        push_adc_literals(&mut out, contents.get(literal_from..at).unwrap_or_default());
        let distance = u16::try_from(distance.saturating_sub(1)).unwrap_or(0);
        let length_field = u8::try_from(length.saturating_sub(SHORTEST_ADC_PHRASE)).unwrap_or(0);
        out.push(0x40 | length_field);
        out.extend_from_slice(&distance.to_be_bytes());
        at = at.saturating_add(length);
        literal_from = at;
    }
    push_adc_literals(&mut out, contents.get(literal_from..).unwrap_or_default());
    out
}

fn push_adc_literals(out: &mut Vec<u8>, literals: &[u8]) {
    for piece in literals.chunks(LONGEST_ADC_LITERAL) {
        let count = u8::try_from(piece.len().saturating_sub(1)).unwrap_or(0);
        out.push(0x80 | count);
        out.extend_from_slice(piece);
    }
}

fn longest_phrase(contents: &[u8], at: usize) -> (usize, usize) {
    const FARTHEST_TRIED: usize = 256;
    let ahead = contents.get(at..).unwrap_or_default();
    (1..=at.min(FARTHEST_TRIED))
        .map(|distance| {
            let from = contents
                .get(at.saturating_sub(distance)..)
                .unwrap_or_default();
            let length = from
                .iter()
                .zip(ahead)
                .take(LONGEST_ADC_PHRASE)
                .take_while(|(before, now)| before == now)
                .count();
            (distance, length)
        })
        .fold(
            (0, 0),
            |best, found| if found.1 > best.1 { found } else { best },
        )
}

fn wide(number: usize) -> u64 {
    u64::try_from(number).unwrap_or(u64::MAX)
}

fn narrow(number: usize) -> u32 {
    u32::try_from(number).unwrap_or(u32::MAX)
}

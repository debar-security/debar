use debar_image::{
    ByteSet, Category, EmbeddedObject, EngineFeature, ExecutableAnchor, FoundAtAnOffset,
    HeldStarts, Hosts, Image, ImageBuilder, Indicator, KindDescription, MagicTable, ObjectKind,
    OffsetsRecorded, OwnBytes, PatternOutcome, PatternSignature, Placement, RecognitionRank,
    SignatureGroup, TopLevelDomain, TypeFinding, TypingRules, UrlList, UrlPattern, UrlRule,
};
use debar_scan::{FinishedObject, ObjectObserver, Verdict, scan};

use crate::binhex::{BinHexFile, NOTICE};
use crate::hfs_plus_volume::{
    File, HfsPlusVolume, Packed, Value, chunks_between_offsets, hfs_plus_volume,
};
use crate::iso_9660_image::{OrderOnTheDisc, a_disc_of};
use crate::lzfse_stream::{BlockKind, lzfse_stream};
use crate::nullsoft_installers::{Method, solid_installer};
use crate::udf_image::{
    Form, PartitionKind, UdfFile, UdfNode, Volume, sealed_again, tagged, udf_image,
};
use crate::windows_executable::{VersionResource, program_with_versions, utf16};
use crate::xml_document::{DECLARATION, Language, base64};
use crate::{
    Held, IN_A_MEMBER, MAIL_MAGIC, RAW, add_body, detected_inside, exact,
    regenerated_reading_named, scanned_reading_within, settings, xar_archive, zip_archive,
};

const RECOGNITION: SignatureGroup = SignatureGroup(7);
const VOLUME_MARK: [u8; 16] = [0xda; 16];
const MARKED: &[u8] = b"in a container MEMBER-END-MARK";
const INSTALLER_MARK: &[u8] = b"\xef\xbe\xad\xdeNullsoftInst";
const INSTALLER_MARK_AT: u32 = 4;
const LZFSE_IN_A_RESOURCE: u32 = 12;
const PLAIN: &[u8] = b"nothing to see in this one";

fn image() -> Vec<u8> {
    let mut builder = ImageBuilder::new();
    builder.set_engine_features(&EngineFeature::ALL);
    builder.set_typing(TypingRules {
        prefix_length: 1024,
        recognition_group: Some(RECOGNITION),
        entries_beyond_the_reference: 0,
        recognition_beyond_the_reference: None,
        text_bytes: ByteSet::of(0x09..=u8::MAX),
        wide_text_retry: None,
        most_found_at_offsets: 5,
    });
    for (magic, kind) in [
        (DECLARATION.as_bytes(), ObjectKind::XmlWord),
        (b"xar!", ObjectKind::Xar),
        (&VOLUME_MARK, ObjectKind::HfsPlusPartition),
        (MAIL_MAGIC, ObjectKind::Mail),
        (NOTICE, ObjectKind::BinHex),
    ] {
        builder.add_type_magic(MagicTable::Files, 0, magic, kind);
    }
    builder.add_type_magic(
        MagicTable::Files,
        INSTALLER_MARK_AT,
        INSTALLER_MARK,
        ObjectKind::NullsoftInstaller,
    );
    for kind in ObjectKind::ALL {
        let is_a_disc = matches!(kind, ObjectKind::Iso9660 | ObjectKind::Udf);
        let found_at_an_offset = if is_a_disc {
            Some(FoundAtAnOffset::RetypesTheObject { hosts: Hosts::Any })
        } else if kind == ObjectKind::ZipSelfExtracting {
            Some(FoundAtAnOffset::Embedded {
                object: EmbeddedObject {
                    scanned_as: ObjectKind::Zip,
                    starts_before_the_match: 0,
                    recorded: OffsetsRecorded::UpToTheTypingRulesCount,
                    held_starts: HeldStarts::CompletingStartFirst,
                },
                hosts: Hosts::Any,
            })
        } else {
            None
        };
        builder.describe_object_kind(
            kind,
            KindDescription {
                format_name: format!("{kind:?}"),
                groups: vec![RAW],
                recognition: RecognitionRank {
                    priority: u32::from(kind.code()),
                    always_replaces: is_a_disc,
                    ..RecognitionRank::default()
                },
                own_bytes: OwnBytes::Matched {
                    as_kind: None,
                    recognising_types: is_a_disc || kind == ObjectKind::BinaryData,
                },
                matched_again_as: None,
                found_in_full_scan_retypes: Vec::new(),
                found_at_an_offset,
                executable: false,
            },
        );
    }
    for (mark, found) in [
        (&b"\x01CD001"[..], ObjectKind::Iso9660),
        (b"\x00BEA01\x01", ObjectKind::Udf),
        (b"PK\x03\x04", ObjectKind::ZipSelfExtracting),
    ] {
        builder
            .add_pattern_signature(&PatternSignature {
                group: RECOGNITION,
                category: Category::Malware,
                placement: Placement::Anywhere,
                report_rank: 0,
                pattern: &exact(mark),
                outcome: PatternOutcome::TypeFound(TypeFinding {
                    found,
                    required: None,
                }),
            })
            .unwrap();
    }
    builder
        .set_top_level_domains(&[TopLevelDomain {
            name: "com",
            ends_an_address: true,
            belongs_to_a_country: false,
        }])
        .unwrap();
    builder.add_url_rule(UrlRule {
        list: UrlList::Monitored,
        pattern: UrlPattern::Host(b"example.com/".to_vec()),
        never_matches: false,
    });
    add_body(&mut builder, RAW, IN_A_MEMBER, b"MEMBER-END-MARK");
    builder.finish().unwrap()
}

fn document_of_a_tag_with_contents(last: &[u8]) -> Vec<u8> {
    let tag = format!(
        "<q{} gfxdata=\"{}\"/>",
        " gfxdata=\"QUJD\"".repeat(2_000),
        base64(last)
    );
    Language::Word.document(&tag)
}

fn document_of_elements_open_around(contents: &[u8]) -> Vec<u8> {
    let named: Vec<String> = (0..200)
        .map(|nth| format!("element-number-{nth}"))
        .collect();
    let opened = format!("<{}>", named.join("><"));
    let closed: Vec<String> = named
        .iter()
        .rev()
        .map(|name| format!("</{name}>"))
        .collect();
    let closed = closed.concat();
    let held = Language::Word.holding(contents);
    Language::Word.document(&format!("{opened}{held}{closed}"))
}

fn xar_of(members: usize, last: &[u8]) -> Vec<u8> {
    let mut archive = xar_archive::Members::default();
    for nth in 0..members {
        let contents = if nth + 1 == members { last } else { PLAIN };
        archive.add(xar_archive::Method::Zlib, contents).unwrap();
    }
    archive.archive().unwrap()
}

fn volume_of(files: usize, last: &[u8]) -> Vec<u8> {
    let files = (0..files)
        .map(|nth| {
            let contents = if nth + 1 == files { last } else { PLAIN };
            File::holding(&format!("f{nth:05}"), contents)
        })
        .collect();
    let mut volume = HfsPlusVolume::of(files);
    volume.boot_blocks = vec![VOLUME_MARK[0]; 1024];
    hfs_plus_volume(&volume).bytes
}

fn volume_with_an_attribute(last: &[u8]) -> Vec<u8> {
    let file =
        File::holding("noted", last).with_an_attribute("note", Value::InTheRecord(PLAIN.to_vec()));
    let mut volume = HfsPlusVolume::of(vec![file]);
    volume.boot_blocks = vec![VOLUME_MARK[0]; 1024];
    hfs_plus_volume(&volume).bytes
}

fn udf_disc_of(files: usize, letters: usize, last: &[u8]) -> Vec<u8> {
    let nodes: Vec<UdfNode> = (0..files)
        .map(|nth| {
            let contents = if nth + 1 == files { last } else { PLAIN };
            let mut file = UdfFile::new(&format!("{nth:0letters$}"), contents);
            file.form = Form::Embedded;
            UdfNode::File(file)
        })
        .collect();
    udf_image(Volume::default(), &nodes)
}

fn zip_behind_other_bytes(members: usize, last: &[u8]) -> Vec<u8> {
    let members: Vec<_> = (0..members)
        .map(|nth| {
            let contents = if nth + 1 == members { last } else { PLAIN };
            zip_archive::Member::stored(&format!("m{nth}"), contents)
        })
        .collect();
    let mut file = vec![0x01, 0x00, 0x02, 0x00];
    file.extend(b"some other bytes before it");
    file.extend(zip_archive::zip_archive(&members));
    file
}

fn mail_of_links(links: usize, last: &[u8]) -> Vec<u8> {
    let mut message =
        b"From: a@example.com\nMIME-Version: 1.0\nContent-Type: text/html\n\n<html>\n".to_vec();
    for _ in 0..links {
        message.extend(b"<a href=\"http://example.com/\">example.com</a>\n");
    }
    message.extend(last);
    message
}

const MAIL_OF_PARTS: &str = "From: a\nContent-Type: multipart/mixed; boundary=b\n\n--b\n";
const BLOCK: &str = "begin 644 x\n#0V%T\n`\nend\n";

fn archive_in_a_mail_behind_a_long_text(last: &[u8]) -> Vec<u8> {
    let long_text = "words of a text\n".repeat(80_000);
    let archive = base64(&zip_behind_other_bytes(40, last));
    format!(
        "{MAIL_OF_PARTS}\n{BLOCK}{long_text}{BLOCK}--b\n\
         Content-Transfer-Encoding: base64\n\n{archive}\n--b--\n"
    )
    .into_bytes()
}

fn mail_of_one_message_repeated(times: usize) -> Vec<u8> {
    let message = base64(format!("From: a\nContent-Type: text/plain\n\n{BLOCK}").as_bytes());
    let part = format!(
        "Content-Type: message/rfc822\nContent-Transfer-Encoding: base64\n\n{message}\n--b\n"
    );
    [MAIL_OF_PARTS.to_owned(), part.repeat(times)]
        .concat()
        .into_bytes()
}

const SECTOR: usize = 2048;
const ANCHOR: usize = 256;
const SEQUENCE: usize = 128;
const LOGICAL_VOLUME: usize = 2;
const PARTITION_DESCRIPTOR: usize = 3;
const PARTITION: usize = 257;
const TABLE_BLOCK: usize = 100;
const FREE_BLOCK: usize = 120;
const UNALLOCATED_SPACE_ENTRY: u16 = 263;
const SPARED_COUNT: u16 = 249;

fn low_32(value: usize) -> [u8; 4] {
    u32::try_from(value).unwrap().to_le_bytes()
}

fn put(disc: &mut [u8], at: usize, bytes: &[u8]) {
    disc[at..at + bytes.len()].copy_from_slice(bytes);
}

fn two_files() -> [UdfNode; 2] {
    ["one", "two"].map(|name| UdfNode::file(name, PLAIN))
}

fn small_disc_in(partition: PartitionKind) -> Vec<u8> {
    let volume = Volume {
        partition,
        ..Volume::default()
    };
    udf_image(volume, &two_files())
}

fn change_in_each_sequence(disc: &mut [u8], descriptor: usize, change: impl Fn(&mut [u8])) {
    let stated = disc[ANCHOR * SECTOR + 28..][..4].try_into().unwrap();
    let reserve = usize::try_from(u32::from_le_bytes(stated)).unwrap();
    for sequence in [SEQUENCE, reserve] {
        let sector = &mut disc[(sequence + descriptor) * SECTOR..][..SECTOR];
        change(sector);
        sealed_again(sector);
    }
}

fn disc_whose_free_space_is_told_of(left_in_it: &[u8]) -> Vec<u8> {
    let mut disc = small_disc_in(PartitionKind::Physical);
    let mut body = vec![0; 20];
    body.extend(low_32(8));
    body.extend([low_32(SECTOR), low_32(FREE_BLOCK)].concat());
    let table = tagged(UNALLOCATED_SPACE_ENTRY, &body, TABLE_BLOCK);
    put(&mut disc, (PARTITION + TABLE_BLOCK) * SECTOR, &table);
    change_in_each_sequence(&mut disc, PARTITION_DESCRIPTOR, |descriptor| {
        put(descriptor, 56, &low_32(SECTOR));
        put(descriptor, 60, &low_32(TABLE_BLOCK));
    });
    put(&mut disc, (PARTITION + FREE_BLOCK) * SECTOR, left_in_it);
    disc
}

fn disc_of_many_spared_packets() -> Vec<u8> {
    let mut disc = small_disc_in(PartitionKind::Spared);
    let table = (PARTITION..disc.len() / SECTOR)
        .find(|sector| disc[sector * SECTOR + 17..].starts_with(b"*UDF Sparing Table"))
        .unwrap()
        * SECTOR;
    let end = 56 + 8 * usize::from(SPARED_COUNT);
    put(&mut disc, table + 48, &SPARED_COUNT.to_le_bytes());
    for nth in 1..usize::from(SPARED_COUNT) {
        let unused = [[0xff; 4], low_32(PARTITION)].concat();
        put(&mut disc, table + 56 + 8 * nth, &unused);
    }
    let checked = u16::try_from(end - 16).unwrap();
    put(&mut disc, table + 10, &checked.to_le_bytes());
    sealed_again(&mut disc[table..table + end]);
    disc
}

fn disc_of_many_partition_maps() -> Vec<u8> {
    const MAPS: usize = 250;
    let mut disc = small_disc_in(PartitionKind::Physical);
    change_in_each_sequence(&mut disc, LOGICAL_VOLUME, |descriptor| {
        put(descriptor, 264, &low_32(6 * MAPS));
        put(descriptor, 268, &low_32(MAPS));
        put(descriptor, 440, &[1, 6, 1, 0, 0, 0].repeat(MAPS));
        put(
            descriptor,
            10,
            &u16::try_from(424 + 6 * MAPS).unwrap().to_le_bytes(),
        );
    });
    disc
}

fn volume_of_a_packed_file(contents: &[u8]) -> Vec<u8> {
    let stream = lzfse_stream(contents, &[BlockKind::PackedWeights], 30_000);
    let fork = chunks_between_offsets(&[stream]);
    let packed = Packed::InTheResourceFork(fork);
    let mut volume = HfsPlusVolume::of(vec![
        File::holding("beside it", PLAIN),
        File::compressed("packed", LZFSE_IN_A_RESOURCE, contents.len(), packed),
    ]);
    volume.boot_blocks = vec![VOLUME_MARK[0]; 1024];
    hfs_plus_volume(&volume).bytes
}

fn lines_ending(last: &[u8]) -> Vec<u8> {
    let mut lines: Vec<u8> = (0..2_000)
        .flat_map(|line| format!("line {line} of a packed file\n").into_bytes())
        .collect();
    lines.extend(last);
    lines
}

fn installer_of_one_stream(method: Method, last: &[u8]) -> Vec<u8> {
    let lines = lines_ending(PLAIN);
    solid_installer(&[PLAIN, &lines, last], method).unwrap()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LastContent {
    IsLeftOut,
    IsFoundInAnotherWay,
}

struct Container {
    name: &'static str,
    little_reading: &'static str,
    holding: fn(&[u8]) -> Vec<u8>,
    last_content: LastContent,
}

const CONTAINERS: [Container; 14] = [
    Container {
        name: "a BinHex file",
        little_reading: "2KiB",
        holding: |last| BinHexFile::holding(last, PLAIN).bytes(),
        last_content: LastContent::IsFoundInAnotherWay,
    },
    Container {
        name: "an XML document of a tag with contents in its attributes",
        little_reading: "64KiB",
        holding: document_of_a_tag_with_contents,
        last_content: LastContent::IsLeftOut,
    },
    Container {
        name: "an XML document of elements open one inside another",
        little_reading: "8KiB",
        holding: document_of_elements_open_around,
        last_content: LastContent::IsLeftOut,
    },
    Container {
        name: "a XAR archive",
        little_reading: "8KiB",
        holding: |last| xar_of(100, last),
        last_content: LastContent::IsFoundInAnotherWay,
    },
    Container {
        name: "an HFS+ volume whose node does not fit",
        little_reading: "2KiB",
        holding: |last| volume_of(20, last),
        last_content: LastContent::IsFoundInAnotherWay,
    },
    Container {
        name: "an HFS+ volume whose node of attributes does not fit",
        little_reading: "2KiB",
        holding: volume_with_an_attribute,
        last_content: LastContent::IsFoundInAnotherWay,
    },
    Container {
        name: "a file an HFS+ volume holds packed with LZFSE",
        little_reading: "512KiB",
        holding: |last| volume_of_a_packed_file(&lines_ending(last)),
        last_content: LastContent::IsLeftOut,
    },
    Container {
        name: "a UDF image of a directory of long names",
        little_reading: "12KiB",
        holding: |last| udf_disc_of(45, 230, last),
        last_content: LastContent::IsLeftOut,
    },
    Container {
        name: "a UDF image whose free space is told of in a block",
        little_reading: "5KiB",
        holding: disc_whose_free_space_is_told_of,
        last_content: LastContent::IsLeftOut,
    },
    Container {
        name: "a ZIP archive behind other bytes, whose directory names members no search opened",
        little_reading: "2KiB",
        holding: |last| zip_behind_other_bytes(40, last),
        last_content: LastContent::IsLeftOut,
    },
    Container {
        name: "a mail of many links",
        little_reading: "64KiB",
        holding: |last| mail_of_links(1_000, last),
        last_content: LastContent::IsFoundInAnotherWay,
    },
    Container {
        name: "an archive in a mail behind a long text whose places are counted",
        little_reading: "9KiB",
        holding: archive_in_a_mail_behind_a_long_text,
        last_content: LastContent::IsFoundInAnotherWay,
    },
    Container {
        name: "an installer whose files are packed together with LZMA",
        little_reading: "64KiB",
        holding: |last| installer_of_one_stream(Method::USUAL_LZMA, last),
        last_content: LastContent::IsLeftOut,
    },
    Container {
        name: "an installer whose files are packed together with bzip2",
        little_reading: "64KiB",
        holding: |last| installer_of_one_stream(Method::Bzip2, last),
        last_content: LastContent::IsLeftOut,
    },
];

fn is_refused_in(image: &Image, name: &str, file: &[u8], little: &str, requirement: &str) {
    let cut = scanned_reading_within(image, file, &[("memory.container-reading", little)]);
    assert!(
        regenerated_reading_named(&cut) && cut.verdict == Verdict::NotWhollyScanned,
        "{requirement}: {name} within {little}: {:?} {:?}",
        cut.verdict,
        cut.limits
    );
    let whole = scanned_reading_within(image, file, &[]);
    assert!(
        !regenerated_reading_named(&whole),
        "{requirement}: {name} at the default: {:?}",
        whole.limits
    );
}

pub fn what_volumes_documents_and_archives_keep_is_held(requirement: &str) {
    let image = image();
    let image = Image::open(&image).unwrap();
    for container in CONTAINERS {
        let Container { name, .. } = container;
        let plain = (container.holding)(PLAIN);
        is_refused_in(&image, name, &plain, container.little_reading, requirement);

        let marked = (container.holding)(MARKED);
        let little = [("memory.container-reading", container.little_reading)];
        let cut = scanned_reading_within(&image, &marked, &little);
        assert_eq!(
            detected_inside(&cut),
            container.last_content == LastContent::IsFoundInAnotherWay,
            "{requirement}: the last content of {name}: {:?}",
            cut.reported
        );
        let whole = scanned_reading_within(&image, &marked, &[]);
        assert!(
            detected_inside(&whole) && !regenerated_reading_named(&whole),
            "{requirement}: {name} at the default: {:?} {:?}",
            whole.limits,
            whole.reported
        );
    }
    what_the_structures_of_a_disc_take_is_held(&image, requirement);
    messages_opened_are_remembered_in_it(&image, requirement);
    the_strings_of_a_programs_versions_are_held(requirement);
}

struct ObjectsCounted(usize);

impl ObjectObserver for ObjectsCounted {
    fn object_finished(&mut self, _object: &FinishedObject<'_>) {
        self.0 += 1;
    }
}

fn messages_opened_are_remembered_in_it(image: &Image, requirement: &str) {
    const MESSAGES: usize = 20;
    let mail = mail_of_one_message_repeated(MESSAGES);
    let objects_within = |given: &[(&str, String)]| {
        let mut objects = ObjectsCounted(0);
        scan(image, &Held(&mail), &settings(given), &mut objects);
        objects.0
    };
    let no_reading = ("memory.container-reading", "0B".to_owned());
    assert_eq!(
        (objects_within(&[]), objects_within(&[no_reading])),
        (1 + MESSAGES, 1 + 2 * MESSAGES),
        "{requirement}: a message with no room to be remembered is opened again"
    );
}

fn what_the_structures_of_a_disc_take_is_held(image: &Image, requirement: &str) {
    for partition in [PartitionKind::Physical, PartitionKind::Spared] {
        let whole = scanned_reading_within(
            image,
            &small_disc_in(partition),
            &[("memory.container-reading", "4KiB")],
        );
        assert_eq!(
            whole.verdict,
            Verdict::NothingFound,
            "{requirement}: a UDF image of two files in a partition {partition:?}: {:?}",
            whole.limits
        );
    }
    for (name, disc, little) in [
        (
            "a UDF image with a sparing table of a whole block",
            disc_of_many_spared_packets(),
            "4KiB",
        ),
        (
            "a UDF image of many partition maps",
            disc_of_many_partition_maps(),
            "12KiB",
        ),
        (
            "an ISO 9660 image of 500 files",
            a_disc_of(500, OrderOnTheDisc::Scattered, false),
            "8KiB",
        ),
    ] {
        is_refused_in(image, name, &disc, little, requirement);
        let whole = scanned_reading_within(image, &disc, &[]);
        assert_eq!(
            whole.verdict,
            Verdict::NothingFound,
            "{requirement}: {name} at the default: {:?}",
            whole.limits
        );
    }
}

const AT_THE_FIRST_STRING: &str = "At.The.First.String";
const AT_THE_LAST_STRING: &str = "At.The.Last.String";

fn image_placing_at_version_strings() -> Vec<u8> {
    const EXECUTABLES: SignatureGroup = SignatureGroup(1);
    let mut builder = ImageBuilder::new();
    builder.set_typing(TypingRules {
        prefix_length: 1024,
        recognition_group: None,
        entries_beyond_the_reference: 0,
        recognition_beyond_the_reference: None,
        text_bytes: ByteSet::of(0x09..=u8::MAX),
        wide_text_retry: None,
        most_found_at_offsets: 5,
    });
    builder.add_type_magic(MagicTable::Files, 0, b"MZ", ObjectKind::WindowsExecutable);
    for (name, key) in [(AT_THE_FIRST_STRING, "first"), (AT_THE_LAST_STRING, "last")] {
        builder
            .add_pattern_signature(&PatternSignature {
                group: EXECUTABLES,
                category: Category::Malware,
                placement: Placement::InExecutable {
                    anchor: ExecutableAnchor::VersionInformation,
                    shift: 0,
                },
                report_rank: 0,
                pattern: &exact(&utf16(key)),
                outcome: PatternOutcome::Detection {
                    name,
                    indicator: Indicator::Strong,
                },
            })
            .unwrap();
    }
    builder.describe_object_kind(
        ObjectKind::WindowsExecutable,
        KindDescription {
            format_name: "a Windows program".to_owned(),
            groups: vec![EXECUTABLES],
            recognition: RecognitionRank::default(),
            own_bytes: OwnBytes::Matched {
                as_kind: None,
                recognising_types: false,
            },
            matched_again_as: None,
            found_in_full_scan_retypes: Vec::new(),
            found_at_an_offset: None,
            executable: true,
        },
    );
    builder.finish().unwrap()
}

fn the_strings_of_a_programs_versions_are_held(requirement: &str) {
    let image = image_placing_at_version_strings();
    let image = Image::open(&image).unwrap();
    let plain = vec![("key", ""); 3_000];
    let programs = [
        (AT_THE_FIRST_STRING, "4KiB", ("first", ""), ("key", "")),
        (AT_THE_LAST_STRING, "4KiB", ("key", ""), ("last", "")),
        (AT_THE_LAST_STRING, "0B", ("first", ""), ("last", "")),
    ];
    for (name, little, first, last) in programs {
        let (first, last) = ([first], [last]);
        let program = program_with_versions(&[
            VersionResource::Strings(&first),
            VersionResource::Strings(&plain),
            VersionResource::Strings(&plain),
            VersionResource::Strings(&last),
        ]);
        let named = |given: &[(&str, &str)]| {
            let report = scanned_reading_within(&image, &program, given);
            let found: Vec<String> = report
                .reported
                .iter()
                .map(|reported| reported.name.to_string())
                .collect();
            (found, regenerated_reading_named(&report), report.verdict)
        };

        let (found, limited, verdict) = named(&[("memory.container-reading", little)]);
        assert!(limited, "{requirement}: {name} within {little}: {found:?}");
        if name == AT_THE_FIRST_STRING {
            assert_eq!(
                found,
                [AT_THE_FIRST_STRING],
                "{requirement}: a string that fits within {little}"
            );
        } else {
            assert_eq!(
                (found, verdict),
                (Vec::new(), Verdict::NotWhollyScanned),
                "{requirement}: strings past those that fit within {little}"
            );
        }

        let (found, limited, _) = named(&[]);
        assert!(
            !limited
                && found
                    .iter()
                    .any(|found| found == name || found == AT_THE_FIRST_STRING),
            "{requirement}: {name} at the default: {found:?}"
        );
    }
}

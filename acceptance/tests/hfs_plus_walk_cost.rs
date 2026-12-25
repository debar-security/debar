#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

#[path = "builders/work_cost.rs"]
#[allow(dead_code)]
mod work_cost;

use std::io::Write as _;

use acceptance::apple_disk_image::{DiskImage, Holding, Partition, SECTOR, apple_disk_image};
use acceptance::hfs_plus_volume::{
    BLOCK, CHUNK, File, HEADER_AT, HfsPlusVolume, NODE, Packed, Value, Written,
    chunks_in_a_resource, hfs_plus_volume,
};
use work_cost::Shape;

const FILE_TYPES: &str = "\
1:EOF-512:6b6f6c79:DMG:CL_TYPE_ANY:CL_TYPE_DMG
4:1024:482B0004:HFS+:CL_TYPE_PART_ANY:CL_TYPE_PART_HFSPLUS
";
const FIRST_BLOCK_IN_A_FORK_AT: usize = 16;
const FORKS_IN_A_RECORD_AT: usize = 88;

fn write_at(bytes: &mut [u8], at: usize, written: &[u8]) {
    bytes[at..at + written.len()].copy_from_slice(written);
}

fn varied(bytes: usize) -> Vec<u8> {
    (0..bytes)
        .map(|at| u8::try_from((at / 251 + at * 7) % 251).unwrap())
        .collect()
}

fn zlib(contents: &[u8]) -> Vec<u8> {
    let mut encoder = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(contents).unwrap();
    encoder.finish().unwrap()
}

fn files(count: usize, of: impl Fn(usize) -> File) -> Vec<File> {
    (0..count).map(of).collect()
}

fn name(number: usize) -> String {
    format!("file {number:06}")
}

fn written(files: Vec<File>) -> Written {
    hfs_plus_volume(&HfsPlusVolume::of(files))
}

fn volume(files: Vec<File>) -> Vec<u8> {
    written(files).bytes
}

fn each_leaf(volume: &mut Written, catalog: usize, mut change: impl FnMut(&mut [u8])) {
    let end = volume.catalog.end;
    for at in (catalog..end).step_by(NODE) {
        let node = &mut volume.bytes[at..at + NODE];
        if node[8] == 0xff {
            change(node);
        }
    }
}

fn each_file_record(volume: &mut Written, mut change: impl FnMut(&mut [u8])) {
    let catalog = volume.catalog.start;
    each_leaf(volume, catalog, |node| {
        let half =
            |node: &[u8], at: usize| usize::from(u16::from_be_bytes([node[at], node[at + 1]]));
        for record in 0..half(node, 10) {
            let at = half(node, NODE - 2 * (record + 1));
            let body = at + 2 + half(node, at);
            if half(node, body) == 2 {
                change(&mut node[body..]);
            }
        }
    });
}

fn sharing_blocks(count: usize, shared: usize, length: usize, contents: &[u8]) -> Vec<u8> {
    let mut all = files(count, |number| File::holding(&name(number), b""));
    all.push(File::holding("shared", contents));
    let mut volume = written(all);
    let first = 1u32;
    each_file_record(&mut volume, |record| {
        if record[FORKS_IN_A_RECORD_AT..FORKS_IN_A_RECORD_AT + 8] == [0; 8] {
            let fork = &mut record[FORKS_IN_A_RECORD_AT..];
            write_at(fork, 0, &u64::try_from(length).unwrap().to_be_bytes());
            let blocks = u32::try_from(shared).unwrap().to_be_bytes();
            write_at(fork, 12, &blocks);
            write_at(fork, FIRST_BLOCK_IN_A_FORK_AT, &first.to_be_bytes());
            write_at(fork, FIRST_BLOCK_IN_A_FORK_AT + 4, &blocks);
        }
    });
    volume.bytes
}

fn in_a_disk_image(volume: &[u8]) -> Vec<u8> {
    let mut volume = volume.to_vec();
    volume.resize(volume.len().next_multiple_of(SECTOR), 0);
    let partition = Partition::named("volume")
        .followed_by(Holding::Zlib, volume.len() / SECTOR, zlib(&volume))
        .terminated();
    apple_disk_image(&DiskImage::of(vec![partition])).bytes
}

fn in_a_volume(
    named: &'static str,
    size: usize,
    of_size: impl Fn(usize) -> Vec<u8> + Send + Sync + 'static,
) -> Shape {
    Shape::new(named, size, move |size| in_a_disk_image(&of_size(size)))
}

fn small_and_large_files() -> Vec<Shape> {
    vec![
        in_a_volume("files of nothing", 2_000, |count| {
            volume(files(count, |number| File::holding(&name(number), b"")))
        }),
        in_a_volume("small files", 300, |count| {
            volume(files(count, |number| {
                File::holding(&name(number), name(number).as_bytes())
            }))
        }),
        in_a_volume("one long file", 200, |blocks| {
            volume(vec![File::holding("long", &varied(blocks * BLOCK))])
        }),
        in_a_volume("a file of single blocks", 400, |blocks| {
            volume(vec![
                File::holding("scattered", &varied(blocks * BLOCK)).in_pieces(blocks),
            ])
        }),
        in_a_volume("files that share zeros behind their ends", 200, |count| {
            sharing_blocks(count, 2 * count, 1, &vec![0; 2 * count * BLOCK])
        }),
        in_a_volume("files that share bytes behind their ends", 40, |count| {
            sharing_blocks(count, count, 1, &varied(count * BLOCK))
        }),
        in_a_volume("files that end one behind another", 100, |count| {
            let mut bytes = vec![0; 2 * count * BLOCK];
            bytes[2 * count * BLOCK - 1] = 1;
            sharing_blocks(count, 2 * count, 1, &bytes)
        }),
    ]
}

fn packed_files() -> Vec<Shape> {
    vec![
        in_a_volume("files packed in their attributes", 200, |count| {
            volume(files(count, |number| {
                let contents = varied(900);
                File::compressed(
                    &name(number),
                    3,
                    contents.len(),
                    Packed::InTheAttribute(zlib(&contents)),
                )
            }))
        }),
        in_a_volume("a file packed in many chunks", 6, |count| {
            let contents = varied(count * CHUNK);
            let chunks: Vec<_> = contents.chunks(CHUNK).map(zlib).collect();
            volume(vec![File::compressed(
                "packed",
                4,
                contents.len(),
                Packed::InTheResourceFork(chunks_in_a_resource(&chunks)),
            )])
        })
        .mostly_copied(),
        in_a_volume("a file stored in its attribute", 300, |count| {
            volume(files(count, |number| {
                File::compressed(&name(number), 1, 700, Packed::InTheAttribute(varied(700)))
            }))
        }),
    ]
}

fn trees() -> Vec<Shape> {
    vec![
        in_a_volume("attributes in their records", 1_000, |count| {
            let mut file = File::holding("one", b"");
            for number in 0..count {
                file = file.with_an_attribute(&name(number), Value::InTheRecord(varied(20)));
            }
            volume(vec![file])
        }),
        in_a_volume("attributes in forks", 200, |count| {
            let mut file = File::holding("one", b"");
            for number in 0..count {
                file = file.with_an_attribute(&name(number), Value::InAFork(varied(300)));
            }
            volume(vec![file])
        }),
        in_a_volume("something in the free space of each leaf", 2_000, |count| {
            let mut volume = written(files(count, |number| File::holding(&name(number), b"")));
            let catalog = volume.catalog.start;
            each_leaf(&mut volume, catalog, |node| {
                let records = usize::from(u16::from_be_bytes([node[10], node[11]]));
                let at = NODE - 2 * (records + 1);
                let free = usize::from(u16::from_be_bytes([node[at], node[at + 1]]));
                let bytes = varied(at - free);
                node[free..at].copy_from_slice(&bytes);
            });
            volume.bytes
        }),
        in_a_volume("nodes nothing reaches", 4_000, |count| {
            let mut volume = written(files(count, |number| File::holding(&name(number), b"")));
            let catalog = volume.catalog.start;
            write_at(&mut volume.bytes, catalog + 16, &[0; 12]);
            volume.bytes
        }),
        in_a_volume("records that end where they start", 4_000, |count| {
            let mut volume = written(files(count, |number| File::holding(&name(number), b"")));
            let catalog = volume.catalog.start;
            each_leaf(&mut volume, catalog, |node| {
                write_at(node, 10, &1_000u16.to_be_bytes());
            });
            volume.bytes
        }),
        in_a_volume("a header that names nothing", 400, |blocks| {
            let mut volume = volume(vec![File::holding("long", &varied(blocks * BLOCK))]);
            write_at(&mut volume, HEADER_AT + 112, &[0; 400]);
            volume
        }),
    ]
}

#[test]
fn reading_an_hfs_plus_volume_costs_what_it_is_charged() {
    let shapes = [small_and_large_files(), packed_files(), trees()];

    work_cost::each_costs_what_it_is_charged(
        "hfs-plus-walk-cost",
        FILE_TYPES,
        &shapes.into_iter().flatten().collect::<Vec<Shape>>(),
    );
}

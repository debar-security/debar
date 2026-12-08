#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use debar_platform::filesystem::publish_read_only_file;
use debar_platform::mapped_file::{FilesystemType, MappedFile, Placement};

const MAPPED_IN_PLACE: [(&str, i64); 7] = [
    ("ext2, ext3 or ext4", 0xEF53),
    ("XFS", 0x5846_5342),
    ("Btrfs", 0x9123_683E),
    ("F2FS", 0xF2F5_2010),
    ("ZFS", 0x2FC1_2FC1),
    ("tmpfs", 0x0102_1994),
    ("overlay", 0x794C_7630),
];

const COPIED_FIRST: [(&str, i64); 7] = [
    ("NFS", 0x6969),
    ("SMB", 0x517B),
    ("SMB2", 0xFE53_4D42),
    ("FUSE", 0x6573_5546),
    ("9p", 0x0102_1997),
    ("virtiofs", 0x6A65_6A63),
    ("vboxsf", 0x786F_4256),
];

const TMPFS: &str = "/dev/shm";

fn scratch_directory(under: &Path, test: &str) -> PathBuf {
    let directory = under.join(format!("debar-image-mapping-{}-{test}", std::process::id()));
    let _ = std::fs::remove_dir_all(&directory);
    std::fs::create_dir_all(&directory).unwrap();
    directory
}

fn an_image(contents: &[u8], test: &str) -> PathBuf {
    let image = scratch_directory(&std::env::temp_dir(), test).join("image");
    publish_read_only_file(&image, contents).unwrap();
    image
}

#[test]
#[cfg_attr(
    miri,
    ignore = "Miri does not support file-backed memory mappings or fstatfs"
)]
fn an_image_is_mapped_in_place_only_from_a_local_filesystem_and_otherwise_from_a_private_copy() {
    let requirement = "An Image Is Mapped In Place Only From A Local Filesystem, And Otherwise From A Private Copy";
    for (name, filesystem) in MAPPED_IN_PLACE {
        assert!(
            FilesystemType(filesystem).is_mapped_in_place(),
            "{requirement}: {name}"
        );
    }
    for (name, filesystem) in COPIED_FIRST {
        assert!(
            !FilesystemType(filesystem).is_mapped_in_place(),
            "{requirement}: {name}"
        );
    }

    let contents: Vec<u8> = (0..=255u8).cycle().take(3 * 4096 + 17).collect();
    let on_tmpfs = scratch_directory(Path::new(TMPFS), "in-place").join("image");
    publish_read_only_file(&on_tmpfs, &contents).unwrap();
    let in_place = MappedFile::open(&on_tmpfs, &std::env::temp_dir()).unwrap();
    assert_eq!(
        in_place.placement(),
        Placement::InPlace,
        "{requirement}: tmpfs"
    );
    assert_eq!(in_place.bytes(), contents.as_slice(), "{requirement}");

    let image = an_image(&contents, "copied");
    let copy_directory = scratch_directory(&std::env::temp_dir(), "copy-directory");
    let copied = MappedFile::open_copied(&image, &copy_directory).unwrap();
    assert!(
        matches!(copied.placement(), Placement::PrivateCopy { .. }),
        "{requirement}"
    );
    assert_eq!(copied.bytes(), contents.as_slice(), "{requirement}");
    assert_eq!(
        std::fs::read_dir(&copy_directory).unwrap().count(),
        0,
        "{requirement}: the copy leaves no name"
    );

    std::fs::set_permissions(&image, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::write(&image, vec![0u8; contents.len()]).unwrap();
    assert_eq!(
        copied.bytes(),
        contents.as_slice(),
        "{requirement}: a change to the image after it is copied"
    );
    std::fs::File::options()
        .write(true)
        .open(&image)
        .unwrap()
        .set_len(10)
        .unwrap();
    assert_eq!(
        copied.bytes(),
        contents.as_slice(),
        "{requirement}: the image shortened after it is copied"
    );
}

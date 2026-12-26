#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]

use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use debar_platform::filesystem::publish_read_only_file;
use debar_platform::mapped_file::{
    CopyRefusal, DeclaredLength, FilesystemType, HowMapped, MappedFile, MappingError, MappingRules,
    Overlay, Placement, SharedFolder, SharedFolderRefusal, vouch_for_a_shared_folder,
};

const MAPPED_IN_PLACE: [(&str, i64); 6] = [
    ("ext2, ext3 or ext4", 0xEF53),
    ("XFS", 0x5846_5342),
    ("Btrfs", 0x9123_683E),
    ("F2FS", 0xF2F5_2010),
    ("ZFS", 0x2FC1_2FC1),
    ("tmpfs", 0x0102_1994),
];

const OVERLAY: i64 = 0x794C_7630;

const COPIED_FIRST: [(&str, i64); 8] = [
    ("overlay", OVERLAY),
    ("NFS", 0x6969),
    ("SMB", 0x517B),
    ("SMB2", 0xFE53_4D42),
    ("FUSE", 0x6573_5546),
    ("9p", 0x0102_1997),
    ("virtiofs", 0x6A65_6A63),
    ("vboxsf", 0x786F_4256),
];

const TMPFS: &str = "/dev/shm";
const TEBIBYTE: u64 = 1024 * 1024 * 1024 * 1024;
const MOUNTS: &str = "/proc/self/mountinfo";
const OVERLAY_NAME: &str = "overlay";

fn scratch_directory(under: &Path, test: &str) -> PathBuf {
    let directory = under.join(format!("debar-image-mapping-{}-{test}", std::process::id()));
    let _ = std::fs::remove_dir_all(&directory);
    std::fs::create_dir_all(&directory).unwrap();
    directory
}

fn mount_point_and_filesystem(line: &str) -> Option<(&str, &str)> {
    let (before, after) = line.split_once(" - ")?;
    Some((before.split(' ').nth(4)?, after.split(' ').next()?))
}

fn filesystem_holding(directory: &Path) -> Option<String> {
    let directory = std::fs::canonicalize(directory).ok()?;
    let mounts = std::fs::read_to_string(MOUNTS).ok()?;
    let mut holding: Option<(usize, &str)> = None;
    for (mount_point, filesystem) in mounts.lines().filter_map(mount_point_and_filesystem) {
        let depth = Path::new(mount_point).components().count();
        if directory.starts_with(mount_point) && holding.is_none_or(|(deepest, _)| depth >= deepest)
        {
            holding = Some((depth, filesystem));
        }
    }
    holding.map(|(_, filesystem)| filesystem.to_owned())
}

fn overlay_mount_points() -> Vec<PathBuf> {
    std::fs::read_to_string(MOUNTS)
        .unwrap_or_default()
        .lines()
        .filter_map(mount_point_and_filesystem)
        .filter(|(_, filesystem)| *filesystem == OVERLAY_NAME)
        .map(|(mount_point, _)| PathBuf::from(mount_point))
        .collect()
}

fn scratch_directory_on_overlay(test: &str) -> Option<PathBuf> {
    let mut parents = vec![PathBuf::from("/var/tmp"), std::env::temp_dir()];
    parents.extend(overlay_mount_points());
    parents.into_iter().find_map(|parent| {
        let directory = parent.join(format!("debar-image-mapping-{}-{test}", std::process::id()));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).ok()?;
        if filesystem_holding(&directory).as_deref() == Some(OVERLAY_NAME) {
            Some(directory)
        } else {
            let _ = std::fs::remove_dir_all(&directory);
            None
        }
    })
}

fn no_overlay_to_test_on(requirement: &str) {
    debar_platform::standard_streams::say_if_anyone_listens(&format!(
        "{requirement}: skipped, no directory this user can write is on an overlay filesystem here, so the overlay placement cannot be observed; the table of which filesystems are mapped in place is proved without one"
    ));
}

fn length_in_its_first_eight_bytes(prefix: &[u8]) -> Option<u64> {
    Some(u64::from_le_bytes(prefix.get(..8)?.try_into().ok()?))
}

fn rules(copy_directory: &Path) -> MappingRules<'_> {
    MappingRules {
        copy_directory,
        largest_copied: u64::MAX,
        declared_length: DeclaredLength {
            prefix_bytes: 8,
            of: length_in_its_first_eight_bytes,
        },
        overlay: Overlay::Copied,
        shared_folder: SharedFolder::NotDeclared,
    }
}

fn declaring(declared: u64, length: usize) -> Vec<u8> {
    let mut contents: Vec<u8> = (0..=255u8).cycle().take(length).collect();
    contents[..8].copy_from_slice(&declared.to_le_bytes());
    contents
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
fn an_image_is_mapped_in_place_from_a_local_filesystem_and_otherwise_from_a_private_copy() {
    let requirement =
        "An Image Is Mapped In Place From A Local Filesystem, And Otherwise From A Private Copy";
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
    for (name, filesystem) in MAPPED_IN_PLACE {
        assert!(
            FilesystemType(filesystem).can_hold_a_private_copy(),
            "{requirement}: a copy on {name}"
        );
    }
    assert!(
        FilesystemType(OVERLAY).can_hold_a_private_copy(),
        "{requirement}: a copy on overlay"
    );
    for (name, filesystem) in COPIED_FIRST.iter().skip(1) {
        assert!(
            !FilesystemType(*filesystem).can_hold_a_private_copy(),
            "{requirement}: a copy on {name}"
        );
    }

    let contents = declaring(3 * 4096 + 17, 3 * 4096 + 17);
    let on_tmpfs_directory = scratch_directory(Path::new(TMPFS), "in-place");
    let on_tmpfs = on_tmpfs_directory.join("image");
    publish_read_only_file(&on_tmpfs, &contents).unwrap();
    let in_place = MappedFile::open(&on_tmpfs, &rules(&std::env::temp_dir())).unwrap();
    let in_place_bytes = in_place.bytes().to_vec();
    let in_place_placement = in_place.placement();
    drop(in_place);
    std::fs::remove_dir_all(&on_tmpfs_directory).unwrap();
    assert_eq!(
        in_place_placement,
        Placement::InPlace,
        "{requirement}: tmpfs"
    );
    assert_eq!(in_place_bytes, contents, "{requirement}");

    let image = an_image(&contents, "copied");
    let copy_directory = scratch_directory(&std::env::temp_dir(), "copy-directory");
    std::fs::set_permissions(&copy_directory, std::fs::Permissions::from_mode(0o1777)).unwrap();
    let copied = MappedFile::open_copied(&image, &rules(&copy_directory)).unwrap();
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
    assert_eq!(
        std::fs::metadata(&copy_directory)
            .unwrap()
            .permissions()
            .mode()
            & 0o7777,
        0o1777,
        "{requirement}: a copy directory other users can write, as a sticky /var/tmp"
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

const CONFIRMED_OWNER: &str =
    "An Image Shown As Owned By The User Debar Runs As Is Used Only When The Kernel Confirms It";
const ADMINISTRATOR: u32 = 0;
const THIS_USER: u32 = 54_321;
const ANOTHER_USER: u32 = 54_322;
const SHOWN_FOR_USERS_WITHOUT_A_NUMBER: u32 = 65_534;
const ACTING_AS_ANY_OWNER: [&str; 2] = ["--inh-caps=+fowner", "--ambient-caps=+fowner"];
const NOT_CONFIRMED: &str = "65534 can stand for every user without a number there; make root there the owner of the image, or run Debar as the user who owns it, under a number of its own";
const UNSHARED: &str = "unshared\n";
const ONCE_USERS_ARE_MAPPED: &str = "echo unshared; read -r mapped; exec \"$@\"";

fn as_user(user: u32, capabilities: &[&str], image_folder: &Path) -> Vec<String> {
    let mut words: Vec<String> = ["setpriv", "--clear-groups"]
        .iter()
        .chain(capabilities)
        .map(ToString::to_string)
        .collect();
    words.extend([
        format!("--reuid={user}"),
        format!("--regid={user}"),
        env!("CARGO_BIN_EXE_process-gate-probe").to_owned(),
        "image-opened-again-while-confined".to_owned(),
        image_folder.to_str().unwrap().to_owned(),
    ]);
    words
}

fn run(words: &[String]) -> Output {
    let (program, arguments) = words.split_first().unwrap();
    Command::new(program).args(arguments).output().unwrap()
}

fn run_where_only_root_and_this_user_have_a_number(words: &[String]) -> Output {
    let mut inside = Command::new("unshare")
        .args(["--user", "--keep-caps", "sh", "-c"])
        .args([ONCE_USERS_ARE_MAPPED, "sh"])
        .args(words)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut unshared = [0; UNSHARED.len()];
    let output = inside.stdout.as_mut().unwrap();
    output.read_exact(&mut unshared).unwrap();
    for map in ["uid_map", "gid_map"] {
        std::fs::write(
            format!("/proc/{}/{map}", inside.id()),
            format!("0 0 1\n{SHOWN_FOR_USERS_WITHOUT_A_NUMBER} {THIS_USER} 1\n"),
        )
        .unwrap();
    }
    inside.stdin.take().unwrap().write_all(b"mapped\n").unwrap();
    inside.wait_with_output().unwrap()
}

fn user_namespaces_can_be_made() -> bool {
    Command::new("unshare")
        .args(["--user", "true"])
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|ended| ended.success())
}

fn image_owned_by(owner: u32) -> PathBuf {
    let image = an_image(b"an image", &format!("owned-by-{owner}"));
    std::os::unix::fs::chown(&image, Some(owner), Some(owner)).unwrap();
    image.parent().unwrap().to_path_buf()
}

fn assert_used_before_and_after_confinement_unless(refused_as: Option<&str>, probed: &Output) {
    assert!(probed.status.success(), "{CONFIRMED_OWNER}: {probed:?}");
    let told: Vec<String> = [&probed.stdout, &probed.stderr]
        .iter()
        .flat_map(|output| {
            String::from_utf8_lossy(output)
                .lines()
                .map(str::to_owned)
                .collect::<Vec<_>>()
        })
        .filter_map(|line| Some(line.strip_prefix("image: ")?.to_owned()))
        .collect();
    assert_eq!(told.len(), 2, "{CONFIRMED_OWNER}: {probed:?}");
    for told in told {
        let as_expected = match (refused_as, told.strip_prefix("refused: ")) {
            (Some(said), Some(refusal)) => refusal.contains(said),
            (None, None) => told == "used",
            _ => false,
        };
        assert!(as_expected, "{CONFIRMED_OWNER}: {told}, not {refused_as:?}");
    }
}

#[test]
#[cfg_attr(miri, ignore = "Miri cannot start a process")]
fn an_image_shown_as_owned_by_the_user_debar_runs_as_is_used_only_when_the_kernel_confirms_it() {
    let folders = [ADMINISTRATOR, THIS_USER, ANOTHER_USER].map(image_owned_by);
    let namespaces = user_namespaces_can_be_made();
    for capabilities in [&[][..], &ACTING_AS_ANY_OWNER] {
        for (folder, refused_as) in folders
            .iter()
            .zip([None, None, Some("is owned by user 54322")])
        {
            let probed = run(&as_user(THIS_USER, capabilities, folder));
            assert_used_before_and_after_confinement_unless(refused_as, &probed);
        }
        if !namespaces {
            continue;
        }
        for (folder, refused_as) in folders.iter().zip([None, None, Some(NOT_CONFIRMED)]) {
            let probed = run_where_only_root_and_this_user_have_a_number(&as_user(
                SHOWN_FOR_USERS_WITHOUT_A_NUMBER,
                capabilities,
                folder,
            ));
            assert_used_before_and_after_confinement_unless(refused_as, &probed);
        }
    }
    for folder in folders {
        std::fs::remove_dir_all(folder).unwrap();
    }
    if !namespaces {
        eprintln!(
            "{CONFIRMED_OWNER}: skipped in part, no user namespace can be made here, so an owner without a number cannot be observed; that Debar believes only the kernel about its own files is proved without one"
        );
    }
}

const VOUCHED_OVERLAY: &str =
    "An Image On Overlay Whose Lower Layers The Operator Vouches For Is Mapped In Place";

#[test]
fn only_overlay_is_mapped_in_place_when_the_operator_vouches_for_its_lower_layers() {
    let requirement = VOUCHED_OVERLAY;
    for shared_folder in [
        SharedFolder::NotDeclared,
        SharedFolder::WrittenOnlyByItsPublisher,
    ] {
        let vouched = FilesystemType(OVERLAY).how_mapped(Overlay::MappedInPlace, shared_folder);
        assert_eq!(
            vouched,
            HowMapped::InPlaceFromAVouchedOverlay,
            "{requirement}: overlay with image.map-overlay-in-place on"
        );
        assert!(
            vouched.checks_the_owner(),
            "{requirement}: its owner is still checked"
        );
        assert_eq!(
            FilesystemType(OVERLAY).how_mapped(Overlay::Copied, shared_folder),
            HowMapped::Copied,
            "{requirement}: overlay with image.map-overlay-in-place off"
        );
        for (name, filesystem) in MAPPED_IN_PLACE {
            assert_eq!(
                FilesystemType(filesystem).how_mapped(Overlay::MappedInPlace, shared_folder),
                HowMapped::InPlace,
                "{requirement}: {name} with image.map-overlay-in-place on"
            );
        }
        for (name, filesystem) in COPIED_FIRST.iter().skip(1) {
            assert_eq!(
                FilesystemType(*filesystem).how_mapped(Overlay::MappedInPlace, shared_folder),
                FilesystemType(*filesystem).how_mapped(Overlay::Copied, shared_folder),
                "{requirement}: {name} with image.map-overlay-in-place on"
            );
        }
    }
}

#[test]
#[cfg_attr(
    miri,
    ignore = "Miri does not support file-backed memory mappings or fstatfs"
)]
fn an_image_on_overlay_is_copied_unless_the_operator_vouches_for_its_lower_layers() {
    let requirement = VOUCHED_OVERLAY;
    let contents = declaring(3 * 4096 + 17, 3 * 4096 + 17);
    let Some(on_overlay_directory) = scratch_directory_on_overlay("overlay") else {
        no_overlay_to_test_on(requirement);
        return;
    };
    let on_overlay = on_overlay_directory.join("image");
    publish_read_only_file(&on_overlay, &contents).unwrap();
    let temporary = std::env::temp_dir();
    let copied_by_default = MappedFile::open(&on_overlay, &rules(&temporary))
        .unwrap()
        .placement();
    let vouched = MappingRules {
        overlay: Overlay::MappedInPlace,
        ..rules(&temporary)
    };
    let mapped_when_vouched = MappedFile::open(&on_overlay, &vouched).unwrap();
    let vouched_bytes = mapped_when_vouched.bytes().to_vec();
    let vouched_placement = mapped_when_vouched.placement();
    drop(mapped_when_vouched);
    std::fs::set_permissions(&on_overlay, std::fs::Permissions::from_mode(0o666)).unwrap();
    let writable_refused = MappedFile::open(&on_overlay, &vouched);
    std::fs::remove_dir_all(&on_overlay_directory).unwrap();
    assert!(
        matches!(writable_refused, Err(MappingError::Writable { .. })),
        "{requirement}: an image anyone may write is still refused"
    );
    assert_eq!(
        copied_by_default,
        Placement::PrivateCopy {
            copied_from: FilesystemType(OVERLAY)
        },
        "{requirement}: an image on the container's own overlay is copied with the setting off"
    );
    assert_eq!(
        vouched_placement,
        Placement::InPlace,
        "{requirement}: and mapped in place with image.map-overlay-in-place on"
    );
    assert_eq!(vouched_bytes, contents, "{requirement}");
}

#[test]
#[cfg_attr(
    miri,
    ignore = "Miri does not support file-backed memory mappings or fstatfs"
)]
fn a_copied_image_is_only_the_length_its_header_declares_into_a_directory_with_room_for_it() {
    let requirement =
        "A Copied Image Is Only The Length Its Header Declares, Into A Directory With Room For It";
    let absent =
        std::env::temp_dir().join(format!("debar-image-mapping-{}-absent", std::process::id()));
    let _ = std::fs::remove_dir_all(&absent);

    let no_header = an_image(b"DEB", "no-header");
    assert!(
        matches!(
            MappedFile::open_copied(&no_header, &rules(&absent)),
            Err(MappingError::NotCopied {
                refusal: CopyRefusal::DeclaresNoLength,
                ..
            })
        ),
        "{requirement}: no header"
    );
    for (test, declared) in [("longer", 4096), ("shorter", 8192)] {
        let image = an_image(&declaring(declared, 6000), test);
        assert!(
            matches!(
                MappedFile::open_copied(&image, &rules(&absent)),
                Err(MappingError::NotCopied {
                    refusal: CopyRefusal::DeclaredLengthDisagrees { length: 6000, .. },
                    ..
                })
            ),
            "{requirement}: {test} than it declares"
        );
    }
    assert!(!absent.exists(), "{requirement}: nothing is made");

    let huge = scratch_directory(&std::env::temp_dir(), "no-room").join("image");
    std::fs::write(&huge, TEBIBYTE.to_le_bytes()).unwrap();
    std::fs::File::options()
        .write(true)
        .open(&huge)
        .unwrap()
        .set_len(TEBIBYTE)
        .unwrap();
    std::fs::set_permissions(&huge, std::fs::Permissions::from_mode(0o444)).unwrap();
    let on_tmpfs = scratch_directory(Path::new(TMPFS), "no-room");
    let refused = MappedFile::open_copied(&huge, &rules(&on_tmpfs));
    let left_in_the_copy_directory = std::fs::read_dir(&on_tmpfs).unwrap().count();
    std::fs::remove_dir_all(&on_tmpfs).unwrap();
    std::fs::remove_dir_all(huge.parent().unwrap()).unwrap();
    let Err(MappingError::NotCopied {
        refusal: CopyRefusal::NoRoom { needed, available },
        ..
    }) = &refused
    else {
        panic!("{requirement}: {:?}", refused.err());
    };
    assert_eq!(*needed, TEBIBYTE, "{requirement}");
    let message = refused.as_ref().err().unwrap().to_string();
    assert!(
        message.contains(&needed.to_string()) && message.contains(&available.to_string()),
        "{requirement}: {message}"
    );
    assert_eq!(left_in_the_copy_directory, 0, "{requirement}");
}

const NETWORK_FILESYSTEMS: [(&str, i64); 3] = [
    ("NFS", 0x6969),
    ("CephFS", 0x00C3_6400),
    ("Lustre", 0x0BD0_0BD0),
];

const NEVER_MAPPED_IN_PLACE_FROM_A_SHARED_FOLDER: [(&str, i64); 8] = [
    ("SMB", 0x517B),
    ("CIFS", 0xFF53_4D42),
    ("SMB2", 0xFE53_4D42),
    ("overlay", OVERLAY),
    ("FUSE", 0x6573_5546),
    ("9p", 0x0102_1997),
    ("virtiofs", 0x6A65_6A63),
    ("vboxsf", 0x786F_4256),
];

#[test]
fn an_image_in_a_shared_folder_written_only_by_the_updater_is_mapped_in_place_from_a_network_filesystem()
 {
    let requirement = "An Image In A Shared Folder Written Only By The Updater Is Mapped In Place From A Network Filesystem";
    let declared = SharedFolder::WrittenOnlyByItsPublisher;
    for (name, filesystem) in NETWORK_FILESYSTEMS {
        let how = FilesystemType(filesystem).how_mapped(Overlay::Copied, declared);
        assert_eq!(
            how,
            HowMapped::InPlaceFromASharedFolder,
            "{requirement}: {name}"
        );
        assert!(
            !how.checks_the_owner(),
            "{requirement}: {name}'s owner is not checked"
        );
        assert_eq!(
            FilesystemType(filesystem).how_mapped(Overlay::Copied, SharedFolder::NotDeclared),
            HowMapped::Copied,
            "{requirement}: {name} with the setting off"
        );
    }
    for (name, filesystem) in MAPPED_IN_PLACE {
        let how = FilesystemType(filesystem).how_mapped(Overlay::Copied, declared);
        assert_eq!(how, HowMapped::InPlace, "{requirement}: {name}");
        assert!(how.checks_the_owner(), "{requirement}: {name}");
    }
    for (name, filesystem) in NEVER_MAPPED_IN_PLACE_FROM_A_SHARED_FOLDER {
        let how = FilesystemType(filesystem).how_mapped(Overlay::Copied, declared);
        assert_eq!(how, HowMapped::Copied, "{requirement}: {name}");
        assert!(how.checks_the_owner(), "{requirement}: {name}");
    }

    let folder = scratch_directory(&std::env::temp_dir(), "shared-folder");
    let owner = std::fs::metadata(&folder).unwrap().uid();
    for (mode, vouched) in [
        (0o755, Ok(())),
        (0o700, Ok(())),
        (
            0o775,
            Err(SharedFolderRefusal::WritableByOthers { mode: 0o775 }),
        ),
        (
            0o757,
            Err(SharedFolderRefusal::WritableByOthers { mode: 0o757 }),
        ),
        (
            0o1777,
            Err(SharedFolderRefusal::WritableByOthers { mode: 0o1777 }),
        ),
    ] {
        std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(mode)).unwrap();
        assert_eq!(
            vouch_for_a_shared_folder(owner, &std::fs::metadata(&folder).unwrap()),
            vouched,
            "{requirement}: a folder of mode {mode:o}"
        );
    }
    std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o755)).unwrap();
    let another_owner = owner.wrapping_add(54_321);
    assert_eq!(
        vouch_for_a_shared_folder(another_owner, &std::fs::metadata(&folder).unwrap()),
        Err(SharedFolderRefusal::OwnedByAnotherUser {
            folder_owner: owner,
            image_owner: another_owner,
        }),
        "{requirement}: an image whose owner does not own its folder"
    );
    std::fs::remove_dir_all(&folder).unwrap();
}

#[test]
#[cfg_attr(
    miri,
    ignore = "Miri does not support file-backed memory mappings or fstatfs"
)]
fn an_image_in_a_shared_folder_written_only_by_the_updater_is_still_refused_when_anyone_may_write_it()
 {
    let requirement = "An Image In A Shared Folder Written Only By The Updater Is Mapped In Place From A Network Filesystem";
    let writable = an_image(&declaring(4096, 4096), "writable-shared");
    std::fs::set_permissions(&writable, std::fs::Permissions::from_mode(0o666)).unwrap();
    let temporary = std::env::temp_dir();
    let declared = MappingRules {
        shared_folder: SharedFolder::WrittenOnlyByItsPublisher,
        ..rules(&temporary)
    };
    let refused = MappedFile::open(&writable, &declared);
    std::fs::remove_dir_all(writable.parent().unwrap()).unwrap();
    assert!(
        matches!(refused, Err(MappingError::Writable { .. })),
        "{requirement}"
    );
}

#[test]
#[cfg_attr(
    miri,
    ignore = "Miri does not support file-backed memory mappings or fstatfs"
)]
fn an_image_mapped_in_place_moves_to_a_private_copy_that_outlives_the_file_it_came_from() {
    let requirement = "An Image In A Shared Folder Written Only By The Updater Is Mapped In Place From A Network Filesystem";
    let contents = declaring(3 * 4096 + 17, 3 * 4096 + 17);
    let on_tmpfs_directory = scratch_directory(Path::new(TMPFS), "moved-to-a-copy");
    let on_tmpfs = on_tmpfs_directory.join("image");
    publish_read_only_file(&on_tmpfs, &contents).unwrap();
    let copy_directory = scratch_directory(&std::env::temp_dir(), "moved-copies");
    let in_place = MappedFile::open(&on_tmpfs, &rules(&copy_directory)).unwrap();
    let identity = in_place.source_identity(&on_tmpfs).unwrap();
    let copied = in_place
        .private_copy(&on_tmpfs, &rules(&copy_directory))
        .unwrap();
    drop(in_place);
    std::fs::remove_dir_all(&on_tmpfs_directory).unwrap();
    let names_left = std::fs::read_dir(&copy_directory).unwrap().count();
    std::fs::remove_dir_all(&copy_directory).unwrap();
    assert!(
        matches!(copied.placement(), Placement::PrivateCopy { .. }),
        "{requirement}"
    );
    assert_eq!(copied.bytes(), contents.as_slice(), "{requirement}");
    assert_eq!(
        copied.source_identity(&on_tmpfs).unwrap(),
        identity,
        "{requirement}"
    );
    assert_eq!(names_left, 0, "{requirement}: the copy leaves no name");
}

#[test]
#[cfg_attr(
    miri,
    ignore = "Miri does not support file-backed memory mappings or fstatfs"
)]
fn a_shared_folder_declaration_leaves_an_image_on_overlay_to_image_map_overlay_in_place() {
    let requirement = "An Image In A Shared Folder Written Only By The Updater Is Mapped In Place From A Network Filesystem";
    let contents = declaring(4096, 4096);
    let Some(on_overlay_directory) = scratch_directory_on_overlay("declared-on-overlay") else {
        no_overlay_to_test_on(requirement);
        return;
    };
    let on_overlay = on_overlay_directory.join("image");
    publish_read_only_file(&on_overlay, &contents).unwrap();
    let temporary = std::env::temp_dir();
    let declared_only = MappingRules {
        shared_folder: SharedFolder::WrittenOnlyByItsPublisher,
        ..rules(&temporary)
    };
    let both_on = MappingRules {
        overlay: Overlay::MappedInPlace,
        ..declared_only
    };
    let placed_when_declared_only = MappedFile::open(&on_overlay, &declared_only)
        .unwrap()
        .placement();
    let placed_with_both_on = MappedFile::open(&on_overlay, &both_on).unwrap().placement();
    std::fs::remove_dir_all(&on_overlay_directory).unwrap();
    assert_eq!(
        placed_when_declared_only,
        Placement::PrivateCopy {
            copied_from: FilesystemType(OVERLAY)
        },
        "{requirement}: overlay is copied first with image.map-overlay-in-place off"
    );
    assert_eq!(
        placed_with_both_on,
        Placement::InPlace,
        "{requirement}: overlay is mapped in place with image.map-overlay-in-place on"
    );
}

#[test]
#[cfg_attr(
    miri,
    ignore = "Miri does not support file-backed memory mappings or fstatfs"
)]
fn a_shared_folder_declaration_changes_nothing_for_an_image_on_a_local_filesystem() {
    let contents = declaring(4096, 4096);
    let on_tmpfs_directory = scratch_directory(Path::new(TMPFS), "declared-shared");
    let on_tmpfs = on_tmpfs_directory.join("image");
    publish_read_only_file(&on_tmpfs, &contents).unwrap();
    let temporary = std::env::temp_dir();
    let declared = MappingRules {
        shared_folder: SharedFolder::WrittenOnlyByItsPublisher,
        ..rules(&temporary)
    };
    let placement = MappedFile::open(&on_tmpfs, &declared).unwrap().placement();
    std::fs::remove_dir_all(&on_tmpfs_directory).unwrap();
    assert_eq!(placement, Placement::InPlace);
}

use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};

use crate::directory_descriptor::DirectoryDescriptor;
use crate::effective_user::{EffectiveUser, UserShown};

const WRITABLE_BY_GROUP_OR_OTHERS: u32 = 0o022;
const STICKY: u32 = 0o1000;
const ROOT: &str = "/";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NotTrustedBecause {
    OwnedBy(u32),
    WritableByOthersWithoutStickyBit,
    WritableByOthers,
    ALinkInItsPath(PathBuf),
    AParentStepInItsPath,
}

#[derive(Debug)]
pub(crate) enum DirectoryRefusal {
    NotTrusted {
        at: PathBuf,
        because: NotTrustedBecause,
    },
    Failed(io::Error),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TrustedAlong {
    TheDirectoryAlone,
    EveryDirectoryOfItsPath,
}

pub(crate) fn open_trusted_directory(
    path: &Path,
    along: TrustedAlong,
) -> Result<DirectoryDescriptor, DirectoryRefusal> {
    let from_the_root;
    let path = if path.is_absolute() {
        path
    } else {
        from_the_root = std::env::current_dir()
            .map_err(DirectoryRefusal::Failed)?
            .join(path);
        &from_the_root
    };
    let start = Path::new(ROOT);
    let mut reached = start.to_path_buf();
    let mut directory = DirectoryDescriptor::open(start).map_err(DirectoryRefusal::Failed)?;
    let every_directory = along == TrustedAlong::EveryDirectoryOfItsPath;
    if every_directory {
        trusted_as_reached(&directory, &reached)?;
    }
    for component in path.components() {
        match component {
            Component::RootDir | Component::Prefix(_) | Component::CurDir => {}
            Component::ParentDir => {
                return Err(DirectoryRefusal::NotTrusted {
                    at: path.to_path_buf(),
                    because: NotTrustedBecause::AParentStepInItsPath,
                });
            }
            Component::Normal(name) => {
                reached.push(name);
                directory = match directory.open_child_place(name) {
                    Ok(child) => child,
                    Err(_) if directory.is_a_link(name) => {
                        return Err(DirectoryRefusal::NotTrusted {
                            because: NotTrustedBecause::ALinkInItsPath(reached.clone()),
                            at: reached,
                        });
                    }
                    Err(reason) => return Err(DirectoryRefusal::Failed(reason)),
                };
                if every_directory {
                    trusted_as_reached(&directory, &reached)?;
                }
            }
        }
    }
    trusted_as_reached(&directory, &reached)?;
    directory
        .opened_for_reading()
        .map_err(DirectoryRefusal::Failed)
}

pub(crate) fn writable_by_no_one_else(
    directory: &DirectoryDescriptor,
    at: &Path,
) -> Result<(), DirectoryRefusal> {
    let found = directory.metadata().map_err(DirectoryRefusal::Failed)?;
    if found.mode() & WRITABLE_BY_GROUP_OR_OTHERS == 0 {
        Ok(())
    } else {
        Err(DirectoryRefusal::NotTrusted {
            at: at.to_path_buf(),
            because: NotTrustedBecause::WritableByOthers,
        })
    }
}

fn trusted_as_reached(
    directory: &DirectoryDescriptor,
    reached: &Path,
) -> Result<(), DirectoryRefusal> {
    match why_not_trusted(directory).map_err(DirectoryRefusal::Failed)? {
        None => Ok(()),
        Some(because) => Err(DirectoryRefusal::NotTrusted {
            at: reached.to_path_buf(),
            because,
        }),
    }
}

fn why_not_trusted(directory: &DirectoryDescriptor) -> io::Result<Option<NotTrustedBecause>> {
    let owner = UserShown::owning(directory.held())?;
    if !EffectiveUser::of_this_process().trusts_files_owned_by(owner) {
        return Ok(Some(NotTrustedBecause::OwnedBy(owner.number())));
    }
    let mode = directory.metadata()?.mode();
    let others_may_write = mode & WRITABLE_BY_GROUP_OR_OTHERS != 0;
    let only_owners_rename = mode & STICKY != 0;
    Ok((others_may_write && !only_owners_rename)
        .then_some(NotTrustedBecause::WritableByOthersWithoutStickyBit))
}

pub(crate) fn only_this_user_makes_names_in(directory: &DirectoryDescriptor) -> io::Result<bool> {
    Ok(
        EffectiveUser::of_this_process().is(UserShown::owning(directory.held())?)
            && directory.metadata()?.mode() & WRITABLE_BY_GROUP_OR_OTHERS == 0,
    )
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::{
        DirectoryDescriptor, DirectoryRefusal, NotTrustedBecause, TrustedAlong,
        only_this_user_makes_names_in, open_trusted_directory,
    };
    use std::os::unix::fs::PermissionsExt as _;
    use std::path::Path;

    #[test]
    #[cfg_attr(
        miri,
        ignore = "Miri cannot open with O_PATH, list a descriptor through /proc or tell the effective user"
    )]
    fn a_path_is_opened_only_if_no_component_is_a_link_or_a_parent_step() {
        let base =
            std::env::temp_dir().join(format!("debar-descriptor-tests-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("real/inner")).unwrap();
        std::os::unix::fs::symlink(base.join("real"), base.join("link")).unwrap();

        assert!(
            open_trusted_directory(&base.join("real/inner"), TrustedAlong::TheDirectoryAlone)
                .is_ok()
        );
        for through_a_link in [base.join("link"), base.join("link/inner")] {
            assert!(matches!(
                open_trusted_directory(&through_a_link, TrustedAlong::TheDirectoryAlone),
                Err(DirectoryRefusal::NotTrusted { because: NotTrustedBecause::ALinkInItsPath(link), .. }) if link == base.join("link")
            ));
        }
        assert!(matches!(
            open_trusted_directory(&base.join("real/.."), TrustedAlong::TheDirectoryAlone),
            Err(DirectoryRefusal::NotTrusted {
                because: NotTrustedBecause::AParentStepInItsPath,
                ..
            })
        ));
    }

    #[test]
    #[cfg_attr(
        miri,
        ignore = "Miri cannot open with O_PATH or tell the effective user"
    )]
    fn only_a_folder_no_one_else_may_write_holds_only_names_this_user_makes() {
        let folder =
            std::env::temp_dir().join(format!("debar-names-made-here-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&folder);
        std::fs::create_dir(&folder).unwrap();
        for (mode, only_this_user) in [
            (0o755, true),
            (0o700, true),
            (0o775, false),
            (0o757, false),
            (0o1777, false),
        ] {
            std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(mode)).unwrap();
            let held = DirectoryDescriptor::open(&folder).unwrap();
            assert_eq!(
                only_this_user_makes_names_in(&held).unwrap(),
                only_this_user,
                "{mode:o}"
            );
        }
        std::fs::remove_dir(&folder).unwrap();
    }

    const ANOTHER_USER: u32 = 54_321;
    const PATH_TO_OPEN: &str = "DEBAR_TEST_PATH_TO_OPEN_WITHOUT_LINKS";
    const OPENED_AS_ANOTHER_USER: &str =
        "directory_trust::tests::opens_the_path_it_is_handed_as_another_user";

    #[test]
    #[ignore = "run only by a_path_through_an_ancestor_another_user_may_only_search_is_opened"]
    fn opens_the_path_it_is_handed_as_another_user() {
        let path = std::env::var_os(PATH_TO_OPEN).unwrap();
        assert!(open_trusted_directory(Path::new(&path), TrustedAlong::TheDirectoryAlone).is_ok());
    }

    #[test]
    #[cfg_attr(miri, ignore = "Miri cannot start a process or open with O_PATH")]
    fn a_path_through_an_ancestor_another_user_may_only_search_is_opened() {
        use std::os::unix::process::CommandExt;

        let base = std::env::temp_dir().join(format!("debar-search-only-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        for (ancestor_mode, case) in [(0o711, "search only"), (0o755, "readable")] {
            let ancestor = base.join(format!("ancestor-{ancestor_mode:o}"));
            let spill = ancestor.join("spill");
            std::fs::create_dir_all(&spill).unwrap();
            std::fs::set_permissions(&ancestor, std::fs::Permissions::from_mode(ancestor_mode))
                .unwrap();
            std::os::unix::fs::chown(&spill, Some(ANOTHER_USER), Some(ANOTHER_USER)).unwrap();

            let opened = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", OPENED_AS_ANOTHER_USER, "--ignored"])
                .env(PATH_TO_OPEN, &spill)
                .uid(ANOTHER_USER)
                .gid(ANOTHER_USER)
                .output()
                .unwrap();

            let report = String::from_utf8_lossy(&opened.stdout);
            assert!(opened.status.success(), "{case}: {report}");
            assert!(
                report.contains("test result: ok. 1 passed;"),
                "{case}: the child ran exactly one test: {report}"
            );
        }
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    #[cfg_attr(
        miri,
        ignore = "Miri cannot open with O_PATH or tell the effective user"
    )]
    fn an_ancestor_others_may_rearrange_is_refused_naming_it_only_when_every_directory_is_checked()
    {
        let base =
            std::env::temp_dir().join(format!("debar-trust-ancestor-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let open_to_all = base.join("open-to-all");
        std::fs::create_dir_all(open_to_all.join("mine")).unwrap();
        std::fs::set_permissions(&open_to_all, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(
            open_trusted_directory(&open_to_all.join("mine"), TrustedAlong::TheDirectoryAlone)
                .is_ok()
        );
        assert!(matches!(
            open_trusted_directory(&open_to_all.join("mine"), TrustedAlong::EveryDirectoryOfItsPath),
            Err(DirectoryRefusal::NotTrusted {
                at,
                because: NotTrustedBecause::WritableByOthersWithoutStickyBit,
            }) if at == open_to_all
        ));
        std::fs::set_permissions(&open_to_all, std::fs::Permissions::from_mode(0o1777)).unwrap();
        assert!(
            open_trusted_directory(
                &open_to_all.join("mine"),
                TrustedAlong::EveryDirectoryOfItsPath
            )
            .is_ok()
        );
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    #[cfg_attr(
        miri,
        ignore = "Miri cannot open with O_PATH or tell the effective user"
    )]
    fn an_ancestor_another_user_owns_is_refused_only_when_every_directory_is_checked() {
        const ANOTHER_USER: u32 = 54_321;
        let base = std::env::temp_dir().join(format!("debar-trust-owner-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let theirs = base.join("theirs");
        let mine = theirs.join("mine");
        std::fs::create_dir_all(&mine).unwrap();
        std::os::unix::fs::chown(&theirs, Some(ANOTHER_USER), None).unwrap();
        assert!(open_trusted_directory(&mine, TrustedAlong::TheDirectoryAlone).is_ok());
        assert!(matches!(
            open_trusted_directory(&mine, TrustedAlong::EveryDirectoryOfItsPath),
            Err(DirectoryRefusal::NotTrusted {
                at,
                because: NotTrustedBecause::OwnedBy(ANOTHER_USER),
            }) if at == theirs
        ));
        std::fs::remove_dir_all(&base).unwrap();
    }
}

use std::fmt;
use std::io;
use std::path::{Component, Path, PathBuf};

use super::{BoundedReadError, read_file_of_at_most};

const PROCESS_FILESYSTEM: &str = "/proc";
const CONTROL_GROUP_FILESYSTEM: &str = "/sys/fs/cgroup";
const MOST_DESCRIPTION_BYTES: u64 = 64 * 1024;
const KIBIBYTE: u64 = 1024;
const UNIFIED_HIERARCHY_PREFIX: &str = "0::";
const UNIFIED_LIMIT_FILE: &str = "memory.max";
const SEPARATE_HIERARCHY_CONTROLLER: &str = "memory";
const SEPARATE_HIERARCHY_LIMIT_FILE: &str = "memory.limit_in_bytes";
const NO_UNIFIED_LIMIT: &str = "max";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemoryThisProcessMayUse {
    pub bytes: u64,
    pub set_by: MemoryLimitSetBy,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MemoryLimitSetBy {
    ControlGroup(PathBuf),
    MachineMemory,
}

#[derive(Debug)]
pub enum MemoryLimitUnread {
    Unreadable(BoundedReadError),
    Unparsable { path: PathBuf },
    GroupOutsideTheMountedHierarchy { group: String },
    NotOnThisSystem,
}

impl fmt::Display for MemoryLimitUnread {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unreadable(error) => write!(formatter, "{error}"),
            Self::Unparsable { path } => {
                write!(formatter, "{} does not hold a memory size", path.display())
            }
            Self::GroupOutsideTheMountedHierarchy { group } => write!(
                formatter,
                "this process's control group {group} lies outside the hierarchy mounted at {CONTROL_GROUP_FILESYSTEM}, so its memory limit cannot be read"
            ),
            Self::NotOnThisSystem => write!(
                formatter,
                "this system offers no control groups or machine memory to read"
            ),
        }
    }
}

impl std::error::Error for MemoryLimitUnread {}

pub fn memory_this_process_may_use() -> Result<MemoryThisProcessMayUse, MemoryLimitUnread> {
    if cfg!(target_os = "linux") {
        memory_under(
            Path::new(PROCESS_FILESYSTEM),
            Path::new(CONTROL_GROUP_FILESYSTEM),
        )
    } else {
        Err(MemoryLimitUnread::NotOnThisSystem)
    }
}

fn memory_under(
    process_filesystem: &Path,
    control_group_filesystem: &Path,
) -> Result<MemoryThisProcessMayUse, MemoryLimitUnread> {
    let machine = MemoryThisProcessMayUse {
        bytes: machine_memory(&process_filesystem.join("meminfo"))?,
        set_by: MemoryLimitSetBy::MachineMemory,
    };
    let groups = description(&process_filesystem.join("self/cgroup"))?;
    let mut least = machine;
    for limit_file in control_group_limit_files(&groups, control_group_filesystem)? {
        if let Some(bytes) = control_group_limit(&limit_file)?
            && bytes < least.bytes
        {
            least = MemoryThisProcessMayUse {
                bytes,
                set_by: MemoryLimitSetBy::ControlGroup(limit_file),
            };
        }
    }
    Ok(least)
}

fn control_group_limit_files(
    groups: &str,
    control_group_filesystem: &Path,
) -> Result<Vec<PathBuf>, MemoryLimitUnread> {
    let mut limit_files = Vec::new();
    for line in groups.lines() {
        let (hierarchy_root, limit_file, group) =
            if let Some(group) = line.strip_prefix(UNIFIED_HIERARCHY_PREFIX) {
                (
                    control_group_filesystem.to_path_buf(),
                    UNIFIED_LIMIT_FILE,
                    group,
                )
            } else {
                let mut fields = line.splitn(3, ':');
                let (Some(_), Some(controllers), Some(group)) =
                    (fields.next(), fields.next(), fields.next())
                else {
                    continue;
                };
                if !controllers
                    .split(',')
                    .any(|controller| controller == SEPARATE_HIERARCHY_CONTROLLER)
                {
                    continue;
                }
                (
                    control_group_filesystem.join(SEPARATE_HIERARCHY_CONTROLLER),
                    SEPARATE_HIERARCHY_LIMIT_FILE,
                    group,
                )
            };
        let mut group = Path::new(group);
        if !group
            .components()
            .all(|component| matches!(component, Component::RootDir | Component::Normal(_)))
        {
            return Err(MemoryLimitUnread::GroupOutsideTheMountedHierarchy {
                group: group.display().to_string(),
            });
        }
        loop {
            let relative = group.strip_prefix("/").unwrap_or(group);
            limit_files.push(hierarchy_root.join(relative).join(limit_file));
            match group.parent() {
                Some(parent) => group = parent,
                None => break,
            }
        }
    }
    Ok(limit_files)
}

fn control_group_limit(limit_file: &Path) -> Result<Option<u64>, MemoryLimitUnread> {
    let text = match read_file_of_at_most(limit_file, MOST_DESCRIPTION_BYTES) {
        Ok(contents) => String::from_utf8(contents).map_err(|_| MemoryLimitUnread::Unparsable {
            path: limit_file.to_path_buf(),
        })?,
        Err(BoundedReadError::Unreadable(error))
            if error.reason.kind() == io::ErrorKind::NotFound =>
        {
            return Ok(None);
        }
        Err(error) => return Err(MemoryLimitUnread::Unreadable(error)),
    };
    let limit = text.trim();
    if limit == NO_UNIFIED_LIMIT {
        return Ok(None);
    }
    limit
        .parse::<u64>()
        .map(Some)
        .map_err(|_| MemoryLimitUnread::Unparsable {
            path: limit_file.to_path_buf(),
        })
}

fn machine_memory(memory_description: &Path) -> Result<u64, MemoryLimitUnread> {
    let text = description(memory_description)?;
    let unparsable = || MemoryLimitUnread::Unparsable {
        path: memory_description.to_path_buf(),
    };
    let total = text
        .lines()
        .find_map(|line| line.strip_prefix("MemTotal:"))
        .ok_or_else(unparsable)?;
    let kibibytes = total
        .trim()
        .strip_suffix("kB")
        .ok_or_else(unparsable)?
        .trim()
        .parse::<u64>()
        .map_err(|_| unparsable())?;
    kibibytes.checked_mul(KIBIBYTE).ok_or_else(unparsable)
}

fn description(path: &Path) -> Result<String, MemoryLimitUnread> {
    let contents = read_file_of_at_most(path, MOST_DESCRIPTION_BYTES)
        .map_err(MemoryLimitUnread::Unreadable)?;
    String::from_utf8(contents).map_err(|_| MemoryLimitUnread::Unparsable {
        path: path.to_path_buf(),
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use std::fs;

    struct Machine {
        root: PathBuf,
    }

    impl Machine {
        fn with(name: &str, groups: &str, memory_kibibytes: u64) -> Self {
            let root = std::env::temp_dir().join(format!(
                "debar-memory-this-process-may-use-{name}-{}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&root);
            fs::create_dir_all(root.join("proc/self")).unwrap();
            fs::create_dir_all(root.join("cgroup")).unwrap();
            fs::write(
                root.join("proc/meminfo"),
                format!("MemTotal:       {memory_kibibytes} kB\nMemFree:        1 kB\n"),
            )
            .unwrap();
            fs::write(root.join("proc/self/cgroup"), groups).unwrap();
            Self { root }
        }

        fn limit(&self, group: &str, file: &str, value: &str) -> PathBuf {
            let folder = self.root.join("cgroup").join(group);
            fs::create_dir_all(&folder).unwrap();
            let path = folder.join(file);
            fs::write(&path, value).unwrap();
            path
        }

        fn memory(&self) -> Result<MemoryThisProcessMayUse, MemoryLimitUnread> {
            memory_under(&self.root.join("proc"), &self.root.join("cgroup"))
        }
    }

    impl Drop for Machine {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    #[test]
    fn without_a_control_group_limit_the_machines_memory_is_what_the_process_may_use() {
        let machine = Machine::with("unlimited", "0::/\n", 2048);
        machine.limit("", "memory.max", "max\n");
        let memory = machine.memory().unwrap();
        assert_eq!(memory.bytes, 2048 * 1024);
        assert_eq!(memory.set_by, MemoryLimitSetBy::MachineMemory);
    }

    #[test]
    fn the_least_limit_of_the_group_and_its_ancestors_is_what_the_process_may_use() {
        let machine = Machine::with("ancestors", "0::/function/invocation\n", 1024 * 1024);
        machine.limit("function/invocation", "memory.max", "max\n");
        let set_by = machine.limit("function", "memory.max", "134217728\n");
        machine.limit("", "memory.max", "268435456\n");
        let memory = machine.memory().unwrap();
        assert_eq!(memory.bytes, 134_217_728);
        assert_eq!(memory.set_by, MemoryLimitSetBy::ControlGroup(set_by));
    }

    #[test]
    fn a_group_the_mounted_hierarchy_does_not_show_falls_back_to_its_root() {
        let machine = Machine::with("namespaced", "0::/docker/abc\n", 1024 * 1024);
        let set_by = machine.limit("", "memory.max", "67108864\n");
        let memory = machine.memory().unwrap();
        assert_eq!(memory.bytes, 67_108_864);
        assert_eq!(memory.set_by, MemoryLimitSetBy::ControlGroup(set_by));
    }

    #[test]
    fn the_separate_memory_hierarchy_is_read_too() {
        let machine = Machine::with(
            "separate",
            "12:cpu,cpuacct:/\n9:memory:/function\n0::/\n",
            1024 * 1024,
        );
        let set_by = machine.limit("memory/function", "memory.limit_in_bytes", "33554432\n");
        let memory = machine.memory().unwrap();
        assert_eq!(memory.bytes, 33_554_432);
        assert_eq!(memory.set_by, MemoryLimitSetBy::ControlGroup(set_by));
    }

    #[test]
    fn a_limit_that_cannot_be_read_for_any_reason_but_its_absence_is_refused() {
        let machine = Machine::with("unreadable", "0::/function\n", 1024 * 1024);
        fs::create_dir_all(machine.root.join("cgroup/function/memory.max")).unwrap();
        assert!(matches!(
            machine.memory(),
            Err(MemoryLimitUnread::Unreadable(_))
        ));
    }

    #[test]
    fn a_group_outside_the_mounted_hierarchy_is_refused() {
        let machine = Machine::with("escaping", "0::/../../function\n", 1024 * 1024);
        machine.limit("", "memory.max", "max\n");
        assert!(matches!(
            machine.memory(),
            Err(MemoryLimitUnread::GroupOutsideTheMountedHierarchy { group }) if group == "/../../function"
        ));
    }

    #[test]
    fn a_limit_that_is_not_a_size_is_refused_naming_its_file() {
        let machine = Machine::with("unparsable", "0::/\n", 1024);
        let path = machine.limit("", "memory.max", "lots\n");
        assert!(matches!(
            machine.memory(),
            Err(MemoryLimitUnread::Unparsable { path: named }) if named == path
        ));
    }
}

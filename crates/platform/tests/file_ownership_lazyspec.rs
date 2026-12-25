#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::panic)]

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fmt::Display;
use std::fs::Permissions;
use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::num::{NonZeroU32, NonZeroUsize};
use std::os::unix::fs::{PermissionsExt as _, chown};
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};

use debar_platform::filesystem::{read_private_file, refuse_unless_only_this_user_may_write};
use debar_platform::listener::{Listener, SocketMode};
use debar_platform::local_client::LocalClient;
use debar_platform::mapped_file::{
    DEFAULT_COPY_DIRECTORY, DeclaredLength, MappedFile, MappingRules, Overlay, SharedFolder,
    why_a_shared_folder_is_refused,
};
use debar_platform::spill::Spill;

const REQUIREMENT: &str = "A User Without A Number In The User Namespace Is Never Taken For The User Debar Runs As Or The Administrator";

const THIS_USER: u32 = 54_321;
const ANOTHER_USER: u32 = 54_322;
const SHOWN_FOR_USERS_WITHOUT_A_NUMBER: u32 = 65_534;

const FOLDER_JUDGED: &str = "DEBAR_TEST_FOLDER_JUDGED";
const JUDGING: &str = "judges_the_folder_it_is_handed";
const JUDGED: &str = "judged ";
const UNSHARED: &str = "unshared\n";
const ONCE_MAPPED: &str = "echo unshared; read -r mapped; exec setpriv \"$@\"";
const TAKEN: &str = "taken";
const CANNOT_BE_TOLD: &str = "a user who cannot be told from this one (65534 is shown";

const KINDS: [&str; 7] = [
    "image",
    "spill directory",
    "update folder",
    "credentials",
    "socket directory",
    "socket answered",
    "shared folder",
];

#[test]
#[cfg_attr(miri, ignore = "Miri cannot start a process")]
fn a_user_without_a_number_in_the_user_namespace_is_never_taken_for_the_user_debar_runs_as_or_the_administrator()
 {
    the_user_with_the_shared_number_uses_its_own_files_where_every_user_has_a_number();
    in_a_user_namespace_only_files_truly_this_users_are_taken_for_its_own();
}

fn in_a_user_namespace_only_files_truly_this_users_are_taken_for_its_own() {
    if !a_user_namespace_can_be_made() {
        eprintln!(
            "{REQUIREMENT}: skipped, no user namespace can be made here, so an owner without a number cannot be observed; that Debar believes only the kernel about such an owner is proved without one"
        );
        return;
    }
    let own = Prepared::owned_by("namespace-own", THIS_USER);
    let of_another = Prepared::owned_by("namespace-another", ANOTHER_USER);

    for (kind, outcome) in own.judged_in_a_user_namespace(&[]) {
        assert_eq!(outcome, TAKEN, "{REQUIREMENT}: its own {kind}");
    }
    for (kind, outcome) in of_another.judged_in_a_user_namespace(&[]) {
        let expected = if kind == "shared folder" {
            "OwnedByAnotherUser { folder_owner: 65534, image_owner: 65534 }"
        } else {
            CANNOT_BE_TOLD
        };
        assert!(
            outcome.contains(expected),
            "{REQUIREMENT}: another's {kind}: {outcome}"
        );
    }
    let as_any_owner = ["--inh-caps=+fowner", "--ambient-caps=+fowner"];
    for (kind, outcome) in own.judged_in_a_user_namespace(&as_any_owner) {
        assert_ne!(
            outcome, TAKEN,
            "{REQUIREMENT}: {kind}, with the right to act as any owner"
        );
    }
}

fn the_user_with_the_shared_number_uses_its_own_files_where_every_user_has_a_number() {
    let own = Prepared::owned_by("numbered-own", SHOWN_FOR_USERS_WITHOUT_A_NUMBER);
    for (kind, outcome) in own.judged_by_the_user_with_the_shared_number() {
        assert_eq!(outcome, TAKEN, "{REQUIREMENT}: its own {kind}");
    }
    let of_another = Prepared::owned_by("numbered-another", ANOTHER_USER);
    for (kind, outcome) in of_another.judged_by_the_user_with_the_shared_number() {
        if kind == "shared folder" {
            assert_eq!(outcome, TAKEN, "{REQUIREMENT}: one owner of both");
        } else {
            assert!(
                outcome.contains("user 54322"),
                "{REQUIREMENT}: another's {kind}: {outcome}"
            );
        }
    }
}

fn a_user_namespace_can_be_made() -> bool {
    Command::new("unshare")
        .args(["--user", "true"])
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|ended| ended.success())
}

struct Prepared {
    base: PathBuf,
    folder: PathBuf,
    tests: PathBuf,
    confined: PathBuf,
    answering: Child,
}

impl Prepared {
    fn owned_by(test: &str, owner: u32) -> Self {
        let base = std::env::temp_dir().join(format!(
            "debar-file-ownership-{}-{test}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&base);
        let folder = base.join("folder");
        std::fs::create_dir_all(folder.join("sockets")).unwrap();
        std::fs::create_dir(folder.join("spill")).unwrap();
        let tests = copied_program(&std::env::current_exe().unwrap(), &base.join("tests"));
        let answering = copied_program(
            Path::new(env!("CARGO_BIN_EXE_listener-gate-probe")),
            &base.join("answering"),
        );
        let confined = copied_program(
            Path::new(env!("CARGO_BIN_EXE_process-gate-probe")),
            &base.join("confined"),
        );
        let image = 16_u64.to_le_bytes().repeat(2);
        for (name, contents, mode) in [
            ("image", image.as_slice(), 0o444),
            ("credentials", b"user:password\n", 0o600),
        ] {
            let path = folder.join(name);
            std::fs::write(&path, contents).unwrap();
            std::fs::set_permissions(&path, Permissions::from_mode(mode)).unwrap();
        }
        if owner != THIS_USER && owner != SHOWN_FOR_USERS_WITHOUT_A_NUMBER {
            std::fs::set_permissions(folder.join("credentials"), Permissions::from_mode(0o644))
                .unwrap();
        }
        for name in ["", "sockets", "spill", "image", "credentials"] {
            let path = folder.join(name);
            if path.is_dir() {
                std::fs::set_permissions(&path, Permissions::from_mode(0o755)).unwrap();
            }
            chown(&path, Some(owner), Some(owner)).unwrap();
        }
        let mut answering = Command::new(&answering)
            .arg("accept-one-on")
            .arg(folder.join("sockets/answered"))
            .uid(owner)
            .gid(owner)
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut listening = String::new();
        BufReader::new(answering.stderr.take().unwrap())
            .read_line(&mut listening)
            .unwrap();
        assert_eq!(listening, "listening\n");
        Self {
            base,
            folder,
            tests,
            confined,
            answering,
        }
    }

    fn judging(&self) -> Vec<OsString> {
        let mut words = vec![self.tests.clone().into_os_string()];
        words.extend(["--exact", JUDGING, "--ignored", "--nocapture"].map(OsString::from));
        words
    }

    fn opening_the_image_while_confined(&self) -> Vec<OsString> {
        vec![
            self.confined.clone().into_os_string(),
            "image-opened-while-confined".into(),
            self.folder.clone().into_os_string(),
        ]
    }

    fn judged_by_the_user_with_the_shared_number(&self) -> BTreeMap<String, String> {
        self.judged_in(|words| {
            let (program, arguments) = words.split_first().unwrap();
            Command::new(program)
                .args(arguments)
                .env(FOLDER_JUDGED, &self.folder)
                .uid(SHOWN_FOR_USERS_WITHOUT_A_NUMBER)
                .gid(SHOWN_FOR_USERS_WITHOUT_A_NUMBER)
                .output()
                .unwrap()
        })
    }

    fn judged_in_a_user_namespace(&self, capabilities: &[&str]) -> BTreeMap<String, String> {
        self.judged_in(|words| {
            let mut inside = Command::new("unshare")
                .args(["--user", "--keep-caps", "sh", "-c", ONCE_MAPPED, "sh"])
                .args(["--reuid=65534", "--regid=65534", "--clear-groups"])
                .args(capabilities)
                .args(words)
                .env(FOLDER_JUDGED, &self.folder)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            let mut unshared = [0; UNSHARED.len()];
            inside
                .stdout
                .as_mut()
                .unwrap()
                .read_exact(&mut unshared)
                .unwrap();
            for map in ["uid_map", "gid_map"] {
                std::fs::write(
                    format!("/proc/{}/{map}", inside.id()),
                    format!("0 0 1\n{SHOWN_FOR_USERS_WITHOUT_A_NUMBER} {THIS_USER} 1\n"),
                )
                .unwrap();
            }
            inside.stdin.take().unwrap().write_all(b"mapped\n").unwrap();
            inside.wait_with_output().unwrap()
        })
    }

    fn judged_in(&self, run: impl Fn(&[OsString]) -> Output) -> BTreeMap<String, String> {
        let judged = run(&self.judging());
        let confined = run(&self.opening_the_image_while_confined());
        for output in [&judged, &confined] {
            assert!(output.status.success(), "{output:?}");
        }
        let mut outcomes: BTreeMap<String, String> = String::from_utf8_lossy(&judged.stdout)
            .lines()
            .filter_map(|line| line.split_once(JUDGED)?.1.split_once(": "))
            .map(|(kind, outcome)| (kind.to_owned(), outcome.to_owned()))
            .collect();
        assert_eq!(outcomes.len(), KINDS.len(), "{outcomes:?}");
        let confined = String::from_utf8_lossy(&confined.stdout);
        let (confinement, outcome) = confined.trim_end().split_once(": ").unwrap();
        outcomes.insert(
            format!("image opened again, {confinement}"),
            outcome.to_owned(),
        );
        outcomes
    }
}

impl Drop for Prepared {
    fn drop(&mut self) {
        let _ = self.answering.kill();
        let _ = self.answering.wait();
        let _ = std::fs::remove_dir_all(&self.base);
    }
}

fn copied_program(program: &Path, to: &Path) -> PathBuf {
    std::fs::copy(program, to).unwrap();
    std::fs::set_permissions(to, Permissions::from_mode(0o755)).unwrap();
    to.to_path_buf()
}

#[test]
#[ignore = "run only by the tests that hand it a folder, as another user"]
fn judges_the_folder_it_is_handed() {
    let folder = PathBuf::from(std::env::var_os(FOLDER_JUDGED).unwrap());
    let rules = MappingRules {
        copy_directory: Path::new(DEFAULT_COPY_DIRECTORY),
        largest_copied: u64::MAX,
        declared_length: DeclaredLength {
            prefix_bytes: 8,
            of: |prefix| Some(u64::from_le_bytes(prefix.try_into().ok()?)),
        },
        overlay: Overlay::MappedInPlace,
        shared_folder: SharedFolder::NotDeclared,
    };
    let sockets = folder.join("sockets");
    let only_its_own = SocketMode::new(0o600).unwrap();
    let judged = [
        outcome(MappedFile::open(&folder.join("image"), &rules)),
        outcome(Spill::in_directory(&folder.join("spill"), NonZeroUsize::MIN).set_up()),
        outcome(refuse_unless_only_this_user_may_write(&folder)),
        outcome(read_private_file(&folder.join("credentials"), 64)),
        outcome(Listener::on_local_path(
            &sockets.join("made"),
            only_its_own,
            NonZeroU32::MIN,
        )),
        outcome(LocalClient::connect(&sockets.join("answered"))),
        why_a_shared_folder_is_refused(
            &std::fs::File::open(folder.join("image")).unwrap(),
            &std::fs::File::open(&folder).unwrap(),
        )
        .unwrap()
        .map_or_else(|| TAKEN.to_owned(), |refusal| format!("{refusal:?}")),
    ];
    for (kind, outcome) in KINDS.iter().zip(judged) {
        println!("{JUDGED}{kind}: {outcome}");
    }
}

fn outcome<T, E: Display>(outcome: Result<T, E>) -> String {
    match outcome {
        Ok(_) => TAKEN.to_owned(),
        Err(refused) => refused.to_string(),
    }
}

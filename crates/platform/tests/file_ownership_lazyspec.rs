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
use std::sync::atomic::{AtomicU32, Ordering};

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
const ONCE_MAPPED: &str = "echo unshared; read -r mapped; exec \"$@\"";
const WITH_THE_SHARED_NUMBER_HIDDEN: &str = "mount -t proc -o subset=pid proc /proc && exec \"$@\"";
const TAKING_AWAY_EVERY_PERMISSION: &str = "umask 0777; exec \"$@\"";
const ACTING_AS_ANY_OWNER: [&str; 2] = ["--inh-caps=+fowner", "--ambient-caps=+fowner"];
const NAMESPACES_NEEDED: [&[&str]; 2] = [&["--user"], &["--mount", "--pid", "--fork"]];
const TAKEN: &str = "taken";
const CANNOT_BE_TOLD: &str = "a user who cannot be told from this one (65534 is shown";

const LOCKED_BY_ANOTHER: &str = "socket another holds the lock of";
const WRITABLE_BY_ALL: u32 = 0o666;
const KINDS: [&str; 8] = [
    "image",
    "spill directory",
    "update folder",
    "credentials",
    "socket directory",
    "socket answered",
    "shared folder",
    LOCKED_BY_ANOTHER,
];

#[test]
#[cfg_attr(miri, ignore = "Miri cannot start a process")]
fn a_user_without_a_number_in_the_user_namespace_is_never_taken_for_the_user_debar_runs_as_or_the_administrator()
 {
    the_user_with_the_shared_number_uses_its_own_files_where_every_user_has_a_number();
    if namespaces_can_be_made() {
        in_a_user_namespace_only_files_truly_this_users_are_taken_for_its_own();
        a_user_whose_number_may_be_the_shared_one_uses_its_own_files();
    } else {
        eprintln!(
            "{REQUIREMENT}: skipped, no namespaces can be made here, so an owner without a number and a system hiding the shared number cannot be observed; that Debar believes only the kernel about such an owner is proved without them"
        );
    }
}

fn the_user_with_the_shared_number_uses_its_own_files_where_every_user_has_a_number() {
    let this_user = SHOWN_FOR_USERS_WITHOUT_A_NUMBER;
    for capabilities in [&[][..], &ACTING_AS_ANY_OWNER] {
        for umask in [&[][..], &["sh", "-c", TAKING_AWAY_EVERY_PERMISSION, "sh"]] {
            let case = format!("{capabilities:?} {umask:?}");
            let user = as_user(this_user, capabilities);
            let run = [umask, &words(&user)].concat();
            all_taken(&Prepared::owned_by(this_user).judged(&run), &case);
        }
        let of_another =
            Prepared::owned_by(ANOTHER_USER).judged(&words(&as_user(this_user, capabilities)));
        for (kind, outcome) in of_another {
            if kind == "shared folder" {
                assert_eq!(outcome, TAKEN, "{REQUIREMENT}: one owner of both");
            } else {
                assert!(
                    outcome.contains("user 54322"),
                    "{REQUIREMENT}: another's {kind}, {capabilities:?}: {outcome}"
                );
            }
        }
    }
}

fn in_a_user_namespace_only_files_truly_this_users_are_taken_for_its_own() {
    for capabilities in [&[][..], &ACTING_AS_ANY_OWNER] {
        let case = format!("in a user namespace, {capabilities:?}");
        all_taken(
            &Prepared::owned_by(THIS_USER).judged_in_a_user_namespace(capabilities),
            &case,
        );
        for (kind, outcome) in
            Prepared::owned_by(ANOTHER_USER).judged_in_a_user_namespace(capabilities)
        {
            let expected = if kind == "shared folder" {
                "OwnedByAnotherUser { folder_owner: 65534, image_owner: 65534 }"
            } else {
                CANNOT_BE_TOLD
            };
            assert!(
                outcome.contains(expected),
                "{REQUIREMENT}: another's {kind}, {case}: {outcome}"
            );
        }
    }
}

fn a_user_whose_number_may_be_the_shared_one_uses_its_own_files() {
    for capabilities in [&[][..], &ACTING_AS_ANY_OWNER] {
        let case = format!("the shared number hidden, {capabilities:?}");
        let user = as_user(THIS_USER, capabilities);
        let run = [
            &["unshare", "--mount", "--pid", "--fork"],
            &["sh", "-c", WITH_THE_SHARED_NUMBER_HIDDEN, "sh"][..],
            &words(&user),
        ]
        .concat();
        all_taken(&Prepared::owned_by(THIS_USER).judged(&run), &case);
        let not_readable = Prepared::owned_by(THIS_USER);
        std::fs::set_permissions(
            not_readable.folder.join("spill"),
            Permissions::from_mode(0o311),
        )
        .unwrap();
        let outcomes = not_readable.judged(&run);
        let outcome = outcomes.get("spill directory").unwrap();
        assert!(
            outcome.contains("overflowuid cannot be read, so 54321 may be shown"),
            "{REQUIREMENT}: a directory that cannot be asked about, {case}: {outcome}"
        );
        for (kind, outcome) in Prepared::owned_by(ANOTHER_USER).judged(&run) {
            assert!(
                outcome.contains("54322") && !outcome.contains("54322 is shown"),
                "{REQUIREMENT}: another's {kind}, {case}: {outcome}"
            );
        }
    }
}

fn all_taken(outcomes: &BTreeMap<String, String>, case: &str) {
    for (kind, outcome) in outcomes {
        assert_eq!(outcome, TAKEN, "{REQUIREMENT}: its own {kind}, {case}");
    }
}

fn as_user(user: u32, capabilities: &[&str]) -> Vec<String> {
    let user = [format!("--reuid={user}"), format!("--regid={user}")];
    ["setpriv", "--clear-groups"]
        .iter()
        .chain(capabilities)
        .map(ToString::to_string)
        .chain(user)
        .collect()
}

fn words(run: &[String]) -> Vec<&str> {
    run.iter().map(String::as_str).collect()
}

fn namespaces_can_be_made() -> bool {
    NAMESPACES_NEEDED.iter().all(|namespaces| {
        Command::new("unshare")
            .args(*namespaces)
            .arg("true")
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|ended| ended.success())
    })
}

struct Prepared {
    owner: u32,
    base: PathBuf,
    folder: PathBuf,
    answering: Child,
}

impl Prepared {
    fn owned_by(owner: u32) -> Self {
        static PREPARED: AtomicU32 = AtomicU32::new(0);
        let base = std::env::temp_dir().join(format!(
            "debar-file-ownership-{}-{}",
            std::process::id(),
            PREPARED.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&base);
        let folder = base.join("folder");
        std::fs::create_dir_all(folder.join("sockets")).unwrap();
        std::fs::create_dir(folder.join("spill")).unwrap();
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
        let mut answering = Command::new(env!("CARGO_BIN_EXE_listener-gate-probe"))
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
        let lock = folder.join("sockets/taken.lock");
        std::fs::write(&lock, b"").unwrap();
        std::fs::set_permissions(&lock, Permissions::from_mode(WRITABLE_BY_ALL)).unwrap();
        chown(&lock, Some(ANOTHER_USER), Some(ANOTHER_USER)).unwrap();
        Self {
            owner,
            base,
            folder,
            answering,
        }
    }

    fn judging() -> Vec<OsString> {
        let mut words = vec![std::env::current_exe().unwrap().into_os_string()];
        words.extend(["--exact", JUDGING, "--ignored", "--nocapture"].map(OsString::from));
        words
    }

    fn opening_the_image_while_confined(&self) -> Vec<OsString> {
        vec![
            env!("CARGO_BIN_EXE_process-gate-probe").into(),
            "image-opened-while-confined".into(),
            self.folder.clone().into_os_string(),
        ]
    }

    fn judged(&self, run: &[&str]) -> BTreeMap<String, String> {
        self.judged_in(|words| {
            let (program, arguments) = run.split_first().unwrap();
            Command::new(program)
                .args(arguments)
                .args(words)
                .env(FOLDER_JUDGED, &self.folder)
                .output()
                .unwrap()
        })
    }

    fn judged_in_a_user_namespace(&self, capabilities: &[&str]) -> BTreeMap<String, String> {
        self.judged_in(|words| {
            let mut inside = Command::new("unshare")
                .args(["--user", "--keep-caps", "sh", "-c", ONCE_MAPPED, "sh"])
                .args(as_user(SHOWN_FOR_USERS_WITHOUT_A_NUMBER, capabilities))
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
        let judged = run(&Self::judging());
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
        let locked_by_another = outcomes.remove(LOCKED_BY_ANOTHER).unwrap();
        if self.owner != ANOTHER_USER {
            assert!(
                locked_by_another.contains("taken.lock is not a file of this user's"),
                "{REQUIREMENT}: {locked_by_another}"
            );
        }
        let lock = std::fs::metadata(self.folder.join("sockets/taken.lock")).unwrap();
        assert_eq!(
            lock.permissions().mode() & 0o777,
            WRITABLE_BY_ALL,
            "{REQUIREMENT}: another's lock was changed"
        );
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
        outcome(Listener::on_local_path(
            &sockets.join("taken"),
            only_its_own,
            NonZeroU32::MIN,
        )),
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

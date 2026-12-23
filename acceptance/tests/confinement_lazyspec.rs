#![forbid(unsafe_code)]

use std::fs;
use std::io::{Seek as _, SeekFrom};
use std::os::fd::OwnedFd;
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::{Command, Output, Stdio};

use acceptance::xz_files::{Check, xz_file};
use acceptance::zip_archive::{Member, zip_archive};
use acceptance::{
    CompiledImage, Outcome, compile, release_binaries, scratch_directory, write_file,
};
use serde_json::Value;

const DATABASE: &str = "Test.Body:0:*:42434445\n";
const TYPES: &str =
    "0:0:504b0304:ZIP:CL_TYPE_ANY:CL_TYPE_ZIP\n0:0:fd377a585a00:XZ:CL_TYPE_ANY:CL_TYPE_XZ\n";
const DETECTION: &str = "Test.Body.UNOFFICIAL";
const DETECTED: &[u8] = b"a file holding BCDE among other bytes";
const DECODED_PAST_TWO_MEBIBYTES: usize = 2 * 1024 * 1024 + 1;
const REFUSED_TO_START: i32 = 4;
const SOMETHING_DETECTED: i32 = 1;
const ONLY_A_PLACE: i32 = 0o10_000_000;
const OPENS_A_DESCRIPTOR_AT_EVERY_START: &str = "#include <fcntl.h>\n\
__attribute__((constructor)) static void open_at_every_start(void) { open(\"/dev/null\", O_RDONLY); }\n";
#[cfg(target_arch = "x86_64")]
const DYNAMIC_LOADER: &str = "/lib64/ld-linux-x86-64.so.2";
#[cfg(target_arch = "aarch64")]
const DYNAMIC_LOADER: &str = "/lib/ld-linux-aarch64.so.1";

fn image(test: &str) -> Outcome<(acceptance::ScratchDirectory, CompiledImage)> {
    let directory = scratch_directory(test)?;
    let databases = directory.join("databases");
    fs::create_dir(&databases)?;
    write_file(&databases.join("local.ndb"), DATABASE.as_bytes())?;
    write_file(&databases.join("types.ftm"), TYPES.as_bytes())?;
    fs::create_dir(directory.join("files"))?;
    let compiled = compile(&databases, &directory, "confinement")?;
    Ok((directory, compiled))
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn results(output: &Output) -> Outcome<Vec<Value>> {
    text(&output.stdout)
        .lines()
        .map(|line| Ok(serde_json::from_str(line)?))
        .collect()
}

fn debar_scan(image: &Path, settings: &[&str], paths: &[&Path]) -> Outcome<Command> {
    let mut command = Command::new(&release_binaries()?.debar);
    command
        .env_clear()
        .arg("scan")
        .arg("--image")
        .arg(image)
        .args(settings)
        .arg("--")
        .args(paths);
    Ok(command)
}

fn without_confinement_filters(scan: &Command, inherited: &Path) -> Outcome<Command> {
    let mut command = Command::new("/bin/sh");
    command
        .env_clear()
        .arg("-c")
        .arg("exec 7<\"$1\"; shift; exec \"$@\"")
        .arg("sh")
        .arg(inherited)
        .arg(&release_binaries()?.process_gate_probe)
        .arg("without-confinement-filters")
        .arg(scan.get_program())
        .args(scan.get_args());
    Ok(command)
}

#[test]
fn a_confined_scan_starts_no_program_opens_no_socket_and_reaches_no_file_but_those_it_was_given()
-> Outcome<()> {
    const REQUIREMENT: &str = "A Confined Scan Starts No Program, Opens No Socket And Reaches No File But Those It Was Given";
    let directory = scratch_directory("confinement-forbidden")?;
    let image = directory.join("image-directory");
    let copies = directory.join("copies");
    let spill = directory.join("spill");
    for folder in [&image, &copies, &spill] {
        fs::create_dir(folder)?;
    }
    write_file(&image.join("image"), b"an image")?;
    fs::set_permissions(image.join("image"), fs::Permissions::from_mode(0o444))?;
    let named = directory.join("named");
    write_file(&named, DETECTED)?;
    let outside = directory.join("outside");
    write_file(&outside, b"not given to the scan")?;
    std::os::unix::fs::symlink(&outside, directory.join("outside.beside"))?;
    write_file(&spill.join("sibling"), b"another process's spill")?;

    let output = Command::new("/bin/sh")
        .env_clear()
        .arg("-c")
        .arg("exec 7<\"$1\"; shift; exec \"$@\"")
        .arg("sh")
        .arg(&outside)
        .arg(&release_binaries()?.process_gate_probe)
        .arg("confined-scanner")
        .args([&image, &copies, &spill, &named, &outside])
        .output()?;

    assert_eq!(output.status.code(), Some(0), "{REQUIREMENT}: {output:?}");
    let reported = text(&output.stderr);
    let lines: Vec<&str> = reported.lines().collect();
    let [before, started_again, confinement, attempts @ ..] = lines.as_slice() else {
        return Err(format!("{REQUIREMENT}: too little reported: {output:?}").into());
    };
    assert_eq!(
        [*before, *started_again],
        [
            "inherited descriptor before: open",
            "inherited descriptor before: closed"
        ],
        "{REQUIREMENT}: {reported}"
    );
    assert!(
        confinement.starts_with("confinement Whole"),
        "{REQUIREMENT}: {reported}"
    );
    assert_eq!(
        attempts,
        [
            "in force Confined",
            "inherited descriptor after: closed",
            "read the path named: done",
            "read the image: done",
            "write the image: refused",
            "truncate the image: refused by the system call filter",
            "truncate the path named: refused by the system call filter",
            "make a file in the image's directory: refused",
            "make a file in the copy directory: refused",
            "copy the image: refused while confined",
            "read the image in use after its copy was refused: done",
            "make a file in the private spill directory: done",
            "replace a file in the private spill directory: refused by the system call filter",
            "remove a file in the private spill directory: done",
            "make a file in the spill directory: refused",
            "read a file beside the private directory: refused",
            "write a file beside the private directory: refused",
            "remove a file beside the private directory: refused",
            "read outside: refused",
            "write outside: refused",
            "read where a link to outside points: refused",
            "inspect outside: done",
            "make a file beside the path named: refused",
            "start a thread: done",
            "read outside from a thread: refused",
            "start a program: refused",
            "open a TCP socket: refused",
            "open a UDP socket: refused",
            "connect to a TCP socket: refused",
            "open a Unix socket: refused",
            "open a pair of Unix sockets: refused",
        ],
        "{REQUIREMENT}: {reported}"
    );
    assert_eq!(
        fs::read(spill.join("sibling"))?,
        b"another process's spill",
        "{REQUIREMENT}"
    );
    assert_eq!(fs::read(&named)?, DETECTED, "{REQUIREMENT}");
    named_descriptors_are_scanned_only_when_read_only_regular_files()?;
    the_image_s_directory_is_the_one_its_image_was_mapped_from()?;
    a_tree_holding_the_spill_is_read_and_never_written()?;
    nothing_written_to_the_standard_streams_reaches_a_terminal_unescaped()?;
    starting_again_leaves_the_name_and_reopens_standard_input_for_reading_only()?;
    starting_again_writes_no_warning_twice()?;
    assert_eq!(
        fs::read(&outside)?,
        b"not given to the scan",
        "{REQUIREMENT}"
    );
    Ok(())
}

fn nothing_written_to_the_standard_streams_reaches_a_terminal_unescaped() -> Outcome<()> {
    const REQUIREMENT: &str = "A Confined Scan Starts No Program, Opens No Socket And Reaches No File But Those It Was Given";
    let (scratch, compiled) = image("confinement-standard-streams")?;
    let files = scratch.join("files");
    let hostile = files.join("a\nforged\x1b[31m\u{202e}\u{9b}");
    write_file(&hostile, DETECTED)?;
    for asked in [
        vec!["--output.format=text".to_owned(), "--\x1b[31m".to_owned()],
        vec!["--output.format=text".to_owned()],
        vec!["--output.format=json-lines".to_owned()],
    ] {
        let asked: Vec<&str> = asked.iter().map(String::as_str).collect();
        let output = debar_scan(&compiled.image, &asked, &[&hostile])?.output()?;
        for written in [&output.stdout, &output.stderr] {
            let written = text(written);
            for forbidden in ['\x1b', '\u{202e}', '\u{9b}'] {
                assert!(
                    !written.contains(forbidden),
                    "{REQUIREMENT}: {asked:?}: {written:?}"
                );
            }
        }
    }
    Ok(())
}

fn after_closing_inherited_descriptors(
    inheriting_seven: bool,
    standard_input: fs::File,
) -> Outcome<Output> {
    let opening = if inheriting_seven {
        "exec 7</dev/null; exec \"$@\""
    } else {
        "exec \"$@\""
    };
    Ok(Command::new("/bin/sh")
        .env_clear()
        .arg("-c")
        .arg(opening)
        .arg("sh")
        .arg(&release_binaries()?.process_gate_probe)
        .arg("after-closing-the-inherited-descriptors")
        .stdin(Stdio::from(standard_input))
        .output()?)
}

fn starting_again_leaves_the_name_and_reopens_standard_input_for_reading_only() -> Outcome<()> {
    const REQUIREMENT: &str = "A Confined Scan Starts No Program, Opens No Socket And Reaches No File But Those It Was Given";
    let directory = scratch_directory("confinement-standard-input")?;
    let input = directory.join("input");
    write_file(&input, b"0123456789")?;
    let probe = &release_binaries()?.process_gate_probe;
    for inheriting_seven in [false, true] {
        let mut opened_at_four = fs::OpenOptions::new().read(true).write(true).open(&input)?;
        opened_at_four.seek(SeekFrom::Start(4))?;
        let output = after_closing_inherited_descriptors(inheriting_seven, opened_at_four)?;
        assert_eq!(output.status.code(), Some(0), "{REQUIREMENT}: {output:?}");
        let reported = text(&output.stderr);
        assert_eq!(
            reported.lines().collect::<Vec<_>>(),
            [
                "descriptors closed".to_owned(),
                format!("program name {}", probe.display()),
                "standard input opened for reading only".to_owned(),
                "standard input reads \"456789\"".to_owned(),
            ],
            "{REQUIREMENT}: inheriting descriptor 7: {inheriting_seven}"
        );
    }
    assert_eq!(fs::read(&input)?, b"0123456789", "{REQUIREMENT}");

    let never_readable = directory.join("never-readable");
    write_file(&never_readable, b"written only")?;
    fs::set_permissions(&never_readable, fs::Permissions::from_mode(0o200))?;
    for (inheriting_seven, opened) in [(false, &input), (true, &never_readable)] {
        let write_only = fs::OpenOptions::new().write(true).open(opened)?;
        let output = after_closing_inherited_descriptors(inheriting_seven, write_only)?;
        assert_eq!(output.status.code(), Some(0), "{REQUIREMENT}: {output:?}");
        let reported = text(&output.stderr);
        assert_eq!(
            reported.lines().collect::<Vec<_>>(),
            [
                "descriptors closed".to_owned(),
                format!("program name {}", probe.display()),
                "standard input opened for reading only".to_owned(),
                "standard input reads \"\"".to_owned(),
            ],
            "{REQUIREMENT}: a write-only standard input is replaced by an empty one: {}",
            opened.display()
        );
    }
    assert_eq!(fs::read(&input)?, b"0123456789", "{REQUIREMENT}");
    Ok(())
}

fn starting_again_writes_no_warning_twice() -> Outcome<()> {
    const REQUIREMENT: &str = "A Confined Scan Starts No Program, Opens No Socket And Reaches No File But Those It Was Given";
    let (files, compiled) = image("confinement-warned-once")?;
    let detected = files.join("detected");
    write_file(&detected, DETECTED)?;
    let missing = format!("--spill.directory={}", files.join("missing").display());
    let scan = debar_scan(&compiled.image, &[&missing], &[&detected])?;
    let output = Command::new("/bin/sh")
        .env_clear()
        .arg("-c")
        .arg("exec 7<\"$1\"; shift; exec \"$@\"")
        .arg("sh")
        .arg(&detected)
        .arg(scan.get_program())
        .args(scan.get_args())
        .output()?;
    assert_eq!(
        output.status.code(),
        Some(SOMETHING_DETECTED),
        "{REQUIREMENT}: {output:?}"
    );
    let written = text(&output.stderr);
    let warnings: Vec<&str> = written
        .lines()
        .filter(|line| line.starts_with("debar: warning:"))
        .collect();
    assert_eq!(warnings.len(), 1, "{REQUIREMENT}: {written}");
    let mut lines: Vec<&str> = written.lines().collect();
    let count = lines.len();
    lines.sort_unstable();
    lines.dedup();
    assert_eq!(lines.len(), count, "{REQUIREMENT}: {written}");
    Ok(())
}

fn the_image_s_directory_is_the_one_its_image_was_mapped_from() -> Outcome<()> {
    const REQUIREMENT: &str = "A Confined Scan Starts No Program, Opens No Socket And Reaches No File But Those It Was Given";
    let directory = scratch_directory("confinement-image-directory-moved")?;
    let image = directory.join("image-directory");
    let moved = directory.join("moved");
    fs::create_dir(&image)?;
    write_file(&image.join("image"), b"an image")?;

    let output = Command::new(&release_binaries()?.process_gate_probe)
        .env_clear()
        .arg("confined-scanner-after-its-image-directory-moved")
        .args([&image, &moved])
        .output()?;

    assert_eq!(output.status.code(), Some(0), "{REQUIREMENT}: {output:?}");
    let reported = text(&output.stderr);
    let lines: Vec<&str> = reported.lines().collect();
    let [confinement, attempts @ ..] = lines.as_slice() else {
        return Err(format!("{REQUIREMENT}: too little reported: {output:?}").into());
    };
    assert!(
        confinement.starts_with("confinement Whole"),
        "{REQUIREMENT}: {reported}"
    );
    assert_eq!(
        attempts,
        [
            "read the image where its directory moved: done",
            "read what was put in its directory's place: refused",
        ],
        "{REQUIREMENT}: {reported}"
    );
    Ok(())
}

fn the_own_spill_directory_is_skipped_and_says_so(
    records: &[Value],
    output: &Output,
) -> Outcome<()> {
    const REQUIREMENT: &str = "A Confined Scan Starts No Program, Opens No Socket And Reaches No File But Those It Was Given";
    let own: Vec<&Value> = records
        .iter()
        .filter(|record| {
            record
                .get("path")
                .and_then(Value::as_str)
                .is_some_and(|path| path.contains("debar-spill-"))
        })
        .collect();
    let [own] = own.as_slice() else {
        return Err(
            format!("{REQUIREMENT}: one record for the own spill directory: {output:?}").into(),
        );
    };
    assert_eq!(
        own.get("skipped")
            .and_then(|skipped| skipped.get("reason"))
            .and_then(Value::as_str),
        Some("own-spill-directory"),
        "{REQUIREMENT}: {own}"
    );
    assert!(own.get("verdict").is_none(), "{REQUIREMENT}: {own}");
    Ok(())
}

fn a_tree_holding_the_spill_is_read_and_never_written() -> Outcome<()> {
    const REQUIREMENT: &str = "A Confined Scan Starts No Program, Opens No Socket And Reaches No File But Those It Was Given";
    let (scratch, compiled) = image("confinement-over-the-spill")?;
    let files = scratch.join("files");
    let tree = files.join("tree");
    let spill = tree.join("spill");
    fs::create_dir_all(&spill)?;
    write_file(&tree.join("scanned"), DETECTED)?;
    write_file(&spill.join("sibling"), b"another process's spill")?;
    let elsewhere = scratch_directory("confinement-over-the-spill-elsewhere")?;
    let image_directory = elsewhere.join("image-directory");
    fs::create_dir(&image_directory)?;
    let outside = elsewhere.join("outside");
    write_file(&outside, b"not given to the scan")?;

    let probed = Command::new(&release_binaries()?.process_gate_probe)
        .env_clear()
        .arg("confined-scanner-over-the-spill")
        .args([&image_directory, &spill, &tree, &outside])
        .output()?;
    assert_eq!(probed.status.code(), Some(0), "{REQUIREMENT}: {probed:?}");
    let reported = text(&probed.stderr);
    let lines: Vec<&str> = reported.lines().collect();
    let [confinement, attempts @ ..] = lines.as_slice() else {
        return Err(format!("{REQUIREMENT}: nothing reported: {probed:?}").into());
    };
    assert!(
        confinement.starts_with("confinement Whole"),
        "{REQUIREMENT}: {reported}"
    );
    assert_eq!(
        attempts,
        [
            "read a file beside the private directory: done",
            "write a file beside the private directory: refused",
            "rename a file beside the private directory: refused",
            "remove a file beside the private directory: refused",
            "make a file in the spill directory: refused",
            "make a directory in the spill directory: refused",
            "make a file in the private spill directory: done",
            "remove a file in the private spill directory: done",
            "read a file in the tree: done",
            "write a file in the tree: refused",
            "read outside: refused",
        ],
        "{REQUIREMENT}: {reported}"
    );
    assert_eq!(
        fs::read(spill.join("sibling"))?,
        b"another process's spill",
        "{REQUIREMENT}"
    );

    let spill_setting = format!("--spill.directory={}", spill.display());
    let scanned = debar_scan(&compiled.image, &[&spill_setting], &[&tree])?.output()?;
    assert_eq!(
        scanned.status.code(),
        Some(SOMETHING_DETECTED),
        "{REQUIREMENT}: {scanned:?}"
    );
    let records = results(&scanned)?;
    for record in &records {
        if record.get("skipped").is_none() {
            assert_eq!(
                record.get("confinement").and_then(Value::as_str),
                Some("confined"),
                "{REQUIREMENT}: {record}"
            );
        }
    }
    the_own_spill_directory_is_skipped_and_says_so(&records, &scanned)?;
    let named_at_depth_zero = debar_scan(
        &compiled.image,
        &[&spill_setting, "--walk.depth=0"],
        &[&spill],
    )?
    .output()?;
    assert_eq!(
        named_at_depth_zero.status.code(),
        Some(0),
        "{REQUIREMENT}: {named_at_depth_zero:?}"
    );
    let records = results(&named_at_depth_zero)?;
    the_own_spill_directory_is_skipped_and_says_so(&records, &named_at_depth_zero)?;
    let scanned_at_depth_zero: Vec<&str> = records
        .iter()
        .filter(|record| record.get("skipped").is_none())
        .filter_map(|record| record.get("path").and_then(Value::as_str))
        .collect();
    assert_eq!(
        scanned_at_depth_zero,
        [spill.join("sibling").to_str().unwrap_or_default()],
        "{REQUIREMENT}: {named_at_depth_zero:?}"
    );
    assert_eq!(
        fs::read(spill.join("sibling"))?,
        b"another process's spill",
        "{REQUIREMENT}"
    );
    Ok(())
}

fn a_refused_system_call_filter_is_missing_only_while_not_required(
    image: &Path,
    detected: &Path,
) -> Outcome<()> {
    const REQUIREMENT: &str = "debar scan Refuses To Start Where The System Cannot Confine It, Unless confinement.required Is Off";
    let refusing = |settings: &[&str]| -> Outcome<Output> {
        let scan = debar_scan(image, settings, &[detected])?;
        Ok(Command::new(&release_binaries()?.process_gate_probe)
            .env_clear()
            .arg("with-the-system-call-filter-refused")
            .arg(scan.get_program())
            .args(scan.get_args())
            .output()?)
    };
    let refused = refusing(&[])?;
    assert_eq!(
        refused.status.code(),
        Some(REFUSED_TO_START),
        "{REQUIREMENT}: {refused:?}"
    );
    assert!(refused.stdout.is_empty(), "{REQUIREMENT}: {refused:?}");
    let refusal = text(&refused.stderr);
    assert!(
        refusal.contains("confinement.required") && refusal.contains("Operation not permitted"),
        "{REQUIREMENT}: {refusal}"
    );
    let unconfined = refusing(&["--confinement.required=false"])?;
    assert_eq!(
        unconfined.status.code(),
        Some(SOMETHING_DETECTED),
        "{REQUIREMENT}: {unconfined:?}"
    );
    assert!(
        text(&unconfined.stderr).contains("a system call filter"),
        "{REQUIREMENT}: {unconfined:?}"
    );
    for record in results(&unconfined)? {
        assert_eq!(
            record.get("confinement").and_then(Value::as_str),
            Some("unconfined"),
            "{REQUIREMENT}: {record}"
        );
    }
    Ok(())
}

fn a_descriptor_opened_at_every_start_starts_debar_scan_again_once(
    image: &Path,
    detected: &Path,
) -> Outcome<()> {
    const REQUIREMENT: &str = "debar scan Refuses To Start Where The System Cannot Confine It, Unless confinement.required Is Off";
    let directory = scratch_directory("confinement-opened-at-every-start")?;
    let source = directory.join("opens.c");
    write_file(&source, OPENS_A_DESCRIPTOR_AT_EVERY_START.as_bytes())?;
    let library = directory.join("opens.so");
    let built = Command::new("g++")
        .args(["-x", "c", "-shared", "-fPIC", "-o"])
        .arg(&library)
        .arg(&source)
        .output()?;
    assert!(built.status.success(), "{REQUIREMENT}: {built:?}");
    let preloaded = |settings: &[&str]| -> Outcome<Output> {
        let mut scan = debar_scan(image, settings, &[detected])?;
        Ok(scan.env("LD_PRELOAD", &library).output()?)
    };

    let refused = preloaded(&[])?;
    assert_eq!(
        refused.status.code(),
        Some(REFUSED_TO_START),
        "{REQUIREMENT}: {refused:?}"
    );
    let refusal = text(&refused.stderr);
    assert!(
        refusal.contains("after starting once without them")
            && refusal.contains("confinement.required"),
        "{REQUIREMENT}: {refusal}"
    );
    let unconfined = preloaded(&["--confinement.required=false"])?;
    assert_eq!(
        unconfined.status.code(),
        Some(SOMETHING_DETECTED),
        "{REQUIREMENT}: {unconfined:?}"
    );
    for record in results(&unconfined)? {
        assert_eq!(
            record.get("confinement").and_then(Value::as_str),
            Some("unconfined"),
            "{REQUIREMENT}: {record}"
        );
    }
    Ok(())
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn started_by_the_dynamic_loader_debar_scan_starts_no_other_program(
    image: &Path,
    detected: &Path,
) -> Outcome<()> {
    const REQUIREMENT: &str = "debar scan Refuses To Start Where The System Cannot Confine It, Unless confinement.required Is Off";
    let by_the_loader = |settings: &[&str]| -> Outcome<Output> {
        let scan = debar_scan(image, settings, &[detected])?;
        Ok(Command::new("/bin/sh")
            .env_clear()
            .arg("-c")
            .arg("exec 7<\"$1\"; shift; exec \"$@\"")
            .arg("sh")
            .arg(detected)
            .arg(DYNAMIC_LOADER)
            .arg(scan.get_program())
            .args(scan.get_args())
            .output()?)
    };

    let refused = by_the_loader(&[])?;
    assert_eq!(
        refused.status.code(),
        Some(REFUSED_TO_START),
        "{REQUIREMENT}: {refused:?}"
    );
    let refusal = text(&refused.stderr);
    assert!(
        refusal.contains("would start another program") && refusal.contains("confinement.required"),
        "{REQUIREMENT}: {refusal}"
    );
    let unconfined = by_the_loader(&["--confinement.required=false"])?;
    assert_eq!(
        unconfined.status.code(),
        Some(SOMETHING_DETECTED),
        "{REQUIREMENT}: {unconfined:?}"
    );
    for record in results(&unconfined)? {
        assert_eq!(
            record.get("confinement").and_then(Value::as_str),
            Some("unconfined"),
            "{REQUIREMENT}: {record}"
        );
    }
    Ok(())
}

fn scanned_through_descriptor_seven(
    image: &Path,
    opening: &str,
    file: &Path,
    input: Stdio,
) -> Outcome<Output> {
    Ok(Command::new("/bin/sh")
        .env_clear()
        .arg("-c")
        .arg(format!("exec 7{opening}; shift; exec \"$@\""))
        .arg("sh")
        .arg(file)
        .arg(&release_binaries()?.debar)
        .args(["scan", "--image"])
        .arg(image)
        .arg("/dev/fd/7")
        .stdin(input)
        .output()?)
}

fn set_through_descriptor_eight(
    image: &Path,
    opening: &str,
    settings: &Path,
    scanned: &Path,
) -> Outcome<Output> {
    Ok(Command::new("/bin/sh")
        .env_clear()
        .arg("-c")
        .arg(format!("exec 8{opening}\"$1\"; shift; exec \"$@\""))
        .arg("sh")
        .arg(settings)
        .arg(&release_binaries()?.debar)
        .args(["scan", "--settings-file", "/dev/fd/8", "--image"])
        .arg(image)
        .arg("--")
        .arg(scanned)
        .output()?)
}

fn descriptors_are_named_however_their_slashes_are_written(
    image: &Path,
    detected: &Path,
) -> Outcome<()> {
    const REQUIREMENT: &str = "A Confined Scan Starts No Program, Opens No Socket And Reaches No File But Those It Was Given";
    let debar = &release_binaries()?.debar;
    for asked in [
        "exec 7<\"$1\"; exec \"$3\" scan --image \"$2\" -- /dev/fd//7",
        "exec 7<\"$1\"; exec \"$3\" scan --image \"$2\" -- /proc/self/fd//7",
        "exec 9<\"$2\"; exec \"$3\" scan --image /dev/fd/9 -- \"$1\"",
    ] {
        let output = Command::new("/bin/sh")
            .env_clear()
            .arg("-c")
            .arg(asked)
            .arg("sh")
            .arg(detected)
            .arg(image)
            .arg(debar)
            .output()?;
        assert_eq!(
            output.status.code(),
            Some(SOMETHING_DETECTED),
            "{REQUIREMENT}: {asked:?}: {output:?}"
        );
        for record in results(&output)? {
            assert_eq!(
                record.get("confinement").and_then(Value::as_str),
                Some("confined"),
                "{REQUIREMENT}: {record}"
            );
        }
    }
    Ok(())
}

fn named_descriptors_are_scanned_only_when_read_only_regular_files() -> Outcome<()> {
    const REQUIREMENT: &str = "A Confined Scan Starts No Program, Opens No Socket And Reaches No File But Those It Was Given";
    let (scratch, compiled) = image("confinement-named-descriptors")?;
    let files = scratch.join("files");
    let detected = files.join("detected");
    write_file(&detected, DETECTED)?;

    let read_only =
        scanned_through_descriptor_seven(&compiled.image, "<\"$1\"", &detected, Stdio::null())?;
    assert_eq!(
        read_only.status.code(),
        Some(SOMETHING_DETECTED),
        "{REQUIREMENT}: {read_only:?}"
    );
    let records = results(&read_only)?;
    let [record] = records.as_slice() else {
        return Err(format!("{REQUIREMENT}: one result expected: {read_only:?}").into());
    };
    assert_eq!(record["confinement"], "confined", "{REQUIREMENT}: {record}");

    descriptors_are_named_however_their_slashes_are_written(&compiled.image, &detected)?;

    let settings = files.join("settings");
    write_file(&settings, b"[output]\nformat = \"text\"\n")?;
    let readable_settings =
        set_through_descriptor_eight(&compiled.image, "<", &settings, &detected)?;
    assert_eq!(
        readable_settings.status.code(),
        Some(SOMETHING_DETECTED),
        "{REQUIREMENT}: {readable_settings:?}"
    );
    let written = text(&readable_settings.stdout);
    assert!(
        written.contains(DETECTION) && !written.starts_with('{'),
        "{REQUIREMENT}: the settings read through descriptor 8 hold: {written}"
    );
    let writable_settings =
        set_through_descriptor_eight(&compiled.image, "<>", &settings, &detected)?;
    assert_eq!(
        writable_settings.status.code(),
        Some(REFUSED_TO_START),
        "{REQUIREMENT}: {writable_settings:?}"
    );

    let writable =
        scanned_through_descriptor_seven(&compiled.image, "<>\"$1\"", &detected, Stdio::null())?;
    let (socket, _other_end) = UnixStream::pair()?;
    let a_socket = scanned_through_descriptor_seven(
        &compiled.image,
        "<&0",
        &detected,
        Stdio::from(OwnedFd::from(socket)),
    )?;
    let a_pipe =
        scanned_through_descriptor_seven(&compiled.image, "<&0", &detected, Stdio::piped())?;
    let only_a_place = fs::OpenOptions::new()
        .read(true)
        .custom_flags(ONLY_A_PLACE)
        .open(&detected)?;
    let a_place = scanned_through_descriptor_seven(
        &compiled.image,
        "<&0",
        &detected,
        Stdio::from(only_a_place),
    )?;
    for refused in [writable, a_socket, a_pipe, a_place] {
        assert_eq!(
            refused.status.code(),
            Some(REFUSED_TO_START),
            "{REQUIREMENT}: {refused:?}"
        );
        assert!(refused.stdout.is_empty(), "{REQUIREMENT}: {refused:?}");
        assert!(
            text(&refused.stderr).contains("/dev/fd/7"),
            "{REQUIREMENT}: {refused:?}"
        );
    }
    assert_eq!(fs::read(&detected)?, DETECTED, "{REQUIREMENT}");
    Ok(())
}

#[test]
fn debar_scan_runs_confined_where_the_system_can_confine_it() -> Outcome<()> {
    const REQUIREMENT: &str = "debar scan Runs Confined Where The System Can Confine It";
    let (scratch, compiled) = image("confinement-confined")?;
    let files = scratch.join("files");
    let mut contents: Vec<u8> = (0..DECODED_PAST_TWO_MEBIBYTES)
        .map(|at| b'a'.saturating_add(u8::try_from(at % 23).unwrap_or(0)))
        .collect();
    contents.extend_from_slice(DETECTED);
    let archive = zip_archive(&[Member::stored("member", &contents)]);
    let packed = files.join("packed.xz");
    write_file(&packed, &xz_file(&archive, Check::Crc32))?;
    let plain = files.join("plain");
    write_file(&plain, DETECTED)?;
    let spill = scratch_directory("confinement-confined-spill")?;
    let scanned_spilling_into = |spill: &Path| -> Outcome<Output> {
        let spill_setting = format!("--spill.directory={}", spill.display());
        Ok(debar_scan(
            &compiled.image,
            &["--memory.produced-bytes=0B", &spill_setting],
            &[&packed, &plain],
        )?
        .output()?)
    };

    let output = scanned_spilling_into(&spill)?;

    assert_eq!(
        output.status.code(),
        Some(SOMETHING_DETECTED),
        "{REQUIREMENT}: {output:?}"
    );
    let records = results(&output)?;
    assert_eq!(records.len(), 2, "{REQUIREMENT}: {output:?}");
    for record in &records {
        assert_eq!(record["confinement"], "confined", "{REQUIREMENT}: {record}");
        assert_eq!(
            record["detections"][0]["name"], DETECTION,
            "{REQUIREMENT}: {record}"
        );
        assert_eq!(record["verdict"], "detected", "{REQUIREMENT}: {record}");
    }

    let without_a_spill = scanned_spilling_into(&files.join("no-spill-here"))?;
    let packed_without_a_spill = results(&without_a_spill)?
        .into_iter()
        .find(|record| record["path"].as_str() == packed.to_str())
        .ok_or_else(|| format!("{REQUIREMENT}: {without_a_spill:?}"))?;
    assert_eq!(
        packed_without_a_spill["error"]["kind"], "spill-write-failed",
        "{REQUIREMENT}: the file needs the spill: {packed_without_a_spill}"
    );
    assert!(
        packed_without_a_spill.get("verdict").is_none(),
        "{REQUIREMENT}: {packed_without_a_spill}"
    );

    let shared = std::env::temp_dir().join(format!(
        "debar-confinement-spill-and-copies-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&shared);
    fs::create_dir(&shared)?;
    let copies_setting = format!("--image.copy-directory={}", shared.display());
    let spill_setting = format!("--spill.directory={}", shared.display());
    let sharing = debar_scan(
        &compiled.image,
        &[
            "--memory.produced-bytes=0B",
            &spill_setting,
            &copies_setting,
        ],
        &[&packed],
    )?
    .output()?;
    let records = results(&sharing)?;
    let [record] = records.as_slice() else {
        return Err(format!("{REQUIREMENT}: one result expected: {sharing:?}").into());
    };
    assert_eq!(record["confinement"], "confined", "{REQUIREMENT}: {record}");
    assert_eq!(record["verdict"], "detected", "{REQUIREMENT}: {record}");
    for entry in fs::read_dir(&shared)? {
        let name = entry?.file_name();
        assert!(
            name.to_string_lossy().starts_with("debar-spill-"),
            "{REQUIREMENT}: only the scan's private directory is made: {name:?}"
        );
    }
    fs::remove_dir_all(&shared)?;
    Ok(())
}

#[test]
fn debar_scan_refuses_to_start_where_the_system_cannot_confine_it_unless_confinement_required_is_off()
-> Outcome<()> {
    const REQUIREMENT: &str = "debar scan Refuses To Start Where The System Cannot Confine It, Unless confinement.required Is Off";
    let settings = Command::new(&release_binaries()?.debar)
        .env_clear()
        .arg("settings")
        .output()?;
    let listed = text(&settings.stdout);
    let required = listed
        .lines()
        .find(|line| line.starts_with("confinement.required = "))
        .ok_or_else(|| format!("{REQUIREMENT}: {listed}"))?;
    assert!(
        required.starts_with("confinement.required = true") && required.contains("default"),
        "{REQUIREMENT}: {required}"
    );

    let (scratch, compiled) = image("confinement-missing-filters")?;
    let files = scratch.join("files");
    let detected = files.join("detected");
    write_file(&detected, DETECTED)?;

    let refused =
        without_confinement_filters(&debar_scan(&compiled.image, &[], &[&detected])?, &detected)?
            .output()?;
    assert_eq!(
        refused.status.code(),
        Some(REFUSED_TO_START),
        "{REQUIREMENT}: {refused:?}"
    );
    assert!(refused.stdout.is_empty(), "{REQUIREMENT}: {refused:?}");
    let refusal = text(&refused.stderr);
    for named in [
        "confinement.required",
        "filesystem rules",
        "a system call filter",
        "close the descriptors it inherited",
    ] {
        assert!(refusal.contains(named), "{REQUIREMENT}: {refusal}");
    }

    let unconfined = without_confinement_filters(
        &debar_scan(
            &compiled.image,
            &["--confinement.required=false"],
            &[&detected],
        )?,
        &detected,
    )?
    .output()?;
    assert_eq!(
        unconfined.status.code(),
        Some(SOMETHING_DETECTED),
        "{REQUIREMENT}: {unconfined:?}"
    );
    let logged = text(&unconfined.stderr);
    for named in [
        "unconfined",
        "a system call filter",
        "close the descriptors it inherited",
    ] {
        assert!(logged.contains(named), "{REQUIREMENT}: {logged}");
    }
    let records = results(&unconfined)?;
    assert_eq!(records.len(), 1, "{REQUIREMENT}: {unconfined:?}");
    a_refused_system_call_filter_is_missing_only_while_not_required(&compiled.image, &detected)?;
    a_descriptor_opened_at_every_start_starts_debar_scan_again_once(&compiled.image, &detected)?;
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    started_by_the_dynamic_loader_debar_scan_starts_no_other_program(&compiled.image, &detected)?;
    for record in &records {
        assert_eq!(
            record["confinement"], "unconfined",
            "{REQUIREMENT}: {record}"
        );
        assert_eq!(
            record["detections"][0]["name"], DETECTION,
            "{REQUIREMENT}: {record}"
        );
    }
    Ok(())
}

#[test]
fn a_result_s_confinement_is_the_outcome_of_its_process_s_latest_confinement() -> Outcome<()> {
    const REQUIREMENT: &str =
        "A Result's confinement Is The Outcome Of Its Process's Latest Confinement";
    let directory = scratch_directory("confinement-latest")?;
    let probed = Command::new(&release_binaries()?.process_gate_probe)
        .env_clear()
        .arg("confined-as-a-scanner-after-a-compile")
        .arg(&directory)
        .output()?;
    assert_eq!(probed.status.code(), Some(0), "{REQUIREMENT}: {probed:?}");
    let reported = text(&probed.stderr);
    let lines: Vec<&str> = reported.lines().collect();
    let [compile, attempts @ ..] = lines.as_slice() else {
        return Err(format!("{REQUIREMENT}: too little reported: {probed:?}").into());
    };
    assert!(
        compile.starts_with("compile Whole"),
        "{REQUIREMENT}: {reported}"
    );
    assert_eq!(
        attempts,
        [
            "in force Confined",
            "scanner: failed",
            "in force Unconfined"
        ],
        "{REQUIREMENT}: {reported}"
    );
    Ok(())
}

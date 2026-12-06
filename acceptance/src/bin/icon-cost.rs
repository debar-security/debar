#![forbid(unsafe_code)]

use std::fs;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use acceptance::windows_executable::{
    IconBitmap, icon_group, icon_resources, program_resources_address, program_with_resources,
};
use acceptance::{
    CompiledImage, Failure, Outcome, compile, instruction_counter, processor_model,
    release_binaries, run, target_directory,
};

const ENTRY_COUNTS: [u16; 2] = [100, 1000];
const SIDE: u32 = 32;
const COLOURS_PER_ICON: u32 = 256;
const PIXELS_PER_COLOUR_SIDE: u32 = 2;
const FILE_TYPES: &str = "0:0:4d5a:DOS executable:CL_TYPE_ANY:CL_TYPE_MSEXE\n";
const ICON_SIGNATURES: &str = "Red.Square:G1:G2:10fe80404fe80804fe80408000000000004000000800ff0000ff0400ff0800ff0000ff0400ff08008c03098c09098c030303060608000013000b64000019\n";
const LOGICAL_SIGNATURES: &str = "Cost.Icons;Engine:51-255,Target:1,IconGroup1:G1;0;4d5a\n";
const ICON_MATCHING_OFF: &str = "PE:0xBFF7F\n";
const PEAK_MEMORY_POLL: Duration = Duration::from_millis(5);

struct Measured {
    instructions: u64,
    seconds: f64,
    peak_kibibytes: u64,
}

fn main() -> ExitCode {
    match measure() {
        Ok(()) => ExitCode::SUCCESS,
        Err(Failure(reason)) => {
            eprintln!("icon-cost: {reason}");
            ExitCode::FAILURE
        }
    }
}

fn measure() -> Outcome<()> {
    let directory = target_directory().join("icon-cost");
    if directory.exists() {
        fs::remove_dir_all(&directory)?;
    }
    fs::create_dir_all(&directory)?;
    let icons_on = databases(&directory.join("on"), None)?;
    let icons_off = databases(&directory.join("off"), Some(ICON_MATCHING_OFF))?;
    println!(
        "icon-cost on {} ({}): {SIDE}x{SIDE} icons of {COLOURS_PER_ICON} colours no other icon has, one per entry",
        processor_model(),
        std::env::consts::ARCH
    );
    println!(
        "| entries | instructions, icons on | instructions, icons off | icons' instructions an entry | seconds on / off | peak KiB on / off, sampled every 5 ms (a lower bound) |"
    );
    println!("| --- | --- | --- | --- | --- | --- |");
    for entries in ENTRY_COUNTS {
        let program = directory.join(format!("icons-{entries}.exe"));
        fs::write(&program, program_of_icons(entries))?;
        let on = scanned(&icons_on, &program, entries, &directory)?;
        let off = scanned(&icons_off, &program, entries, &directory)?;
        let per_entry = on
            .instructions
            .saturating_sub(off.instructions)
            .checked_div(u64::from(entries))
            .unwrap_or(0);
        println!(
            "| {entries} | {} | {} | {per_entry} | {:.2} / {:.2} | {} / {} |",
            on.instructions,
            off.instructions,
            on.seconds,
            off.seconds,
            on.peak_kibibytes,
            off.peak_kibibytes
        );
    }
    Ok(())
}

fn databases(into: &Path, switch_lines: Option<&str>) -> Outcome<CompiledImage> {
    let databases = into.join("databases");
    fs::create_dir_all(&databases)?;
    fs::write(databases.join("types.ftm"), FILE_TYPES)?;
    fs::write(databases.join("local.idb"), ICON_SIGNATURES)?;
    fs::write(databases.join("local.ldb"), LOGICAL_SIGNATURES)?;
    if let Some(switch_lines) = switch_lines {
        fs::write(databases.join("local.cfg"), switch_lines)?;
    }
    compile(&databases, into, "icons")
}

fn program_of_icons(entries: u16) -> Vec<u8> {
    let ids: Vec<u16> = (1..=entries).collect();
    let icons: Vec<(u16, Vec<u8>)> = ids.iter().map(|id| (*id, icon_of(*id))).collect();
    program_with_resources(&icon_resources(
        program_resources_address(),
        &[(1, vec![icon_group(&ids)])],
        &icons,
    ))
}

fn icon_of(id: u16) -> Vec<u8> {
    let colours_a_row = SIDE / PIXELS_PER_COLOUR_SIDE;
    let rows: Vec<Vec<u8>> = (0..SIDE)
        .map(|y| {
            (0..SIDE)
                .flat_map(|x| {
                    let colour = u32::from(id)
                        .saturating_mul(COLOURS_PER_ICON)
                        .saturating_add((y / PIXELS_PER_COLOUR_SIDE).saturating_mul(colours_a_row))
                        .saturating_add(x / PIXELS_PER_COLOUR_SIDE);
                    let [blue, green, red, _] = colour.to_le_bytes();
                    [blue, green, red]
                })
                .collect()
        })
        .collect();
    IconBitmap {
        side: SIDE,
        depth: 24,
        palette: &[],
        rows_from_the_top: &rows,
    }
    .bytes()
}

fn scanned(
    image: &CompiledImage,
    program: &Path,
    entries: u16,
    directory: &Path,
) -> Outcome<Measured> {
    let arguments = scan_arguments(&image.image, program, entries)?;
    let profile = directory.join("callgrind.out");
    run(instruction_counter("callgrind")
        .arg(format!("--callgrind-out-file={}", profile.display()))
        .args(&arguments))?;
    let instructions = fs::read_to_string(&profile)?
        .lines()
        .find_map(|line| {
            line.strip_prefix("summary:")
                .or_else(|| line.strip_prefix("totals:"))
        })
        .and_then(|count| count.trim().parse().ok())
        .ok_or_else(|| Failure("callgrind wrote no instruction count".to_owned()))?;
    let started = Instant::now();
    let Some((debar, scan_arguments)) = arguments.split_first() else {
        return Err(Failure("no command to scan with".to_owned()));
    };
    let peak_kibibytes = peak_memory_of(Command::new(debar).args(scan_arguments))?;
    Ok(Measured {
        instructions,
        seconds: started.elapsed().as_secs_f64(),
        peak_kibibytes,
    })
}

fn scan_arguments(image: &Path, program: &Path, entries: u16) -> Outcome<Vec<PathBuf>> {
    Ok(vec![
        release_binaries()?.debar.clone(),
        PathBuf::from("scan"),
        PathBuf::from("--image"),
        image.to_path_buf(),
        PathBuf::from("--limits.scan-time=unbounded"),
        PathBuf::from(format!("--limits.icon-group-entries={entries}")),
        program.to_path_buf(),
    ])
}

enum ScanEnd {
    Succeeded,
    Failed { status: String, stderr: String },
}

fn peak_memory_of(command: &mut Command) -> Outcome<u64> {
    let mut child = command
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()?;
    let status_file = PathBuf::from(format!("/proc/{}/status", child.id()));
    let mut peak = None;
    let status = loop {
        if let Some(sampled) = sampled_high_water_mark(&status_file) {
            peak = Some(peak.map_or(sampled, |known: u64| known.max(sampled)));
        }
        if let Some(status) = child.try_wait()? {
            break status;
        }
        thread::sleep(PEAK_MEMORY_POLL);
    };
    let ended = if status.success() {
        ScanEnd::Succeeded
    } else {
        let mut stderr = String::new();
        if let Some(mut pipe) = child.stderr.take() {
            pipe.read_to_string(&mut stderr)?;
        }
        ScanEnd::Failed {
            status: status.to_string(),
            stderr,
        }
    };
    peak_of_the_scan(ended, peak)
}

fn peak_of_the_scan(ended: ScanEnd, sampled_peak: Option<u64>) -> Outcome<u64> {
    match (ended, sampled_peak) {
        (ScanEnd::Failed { status, stderr }, _) => {
            Err(Failure(format!("the scan ended with {status}: {stderr}")))
        }
        (ScanEnd::Succeeded, None) => Err(Failure(
            "the scan ended before its memory could be sampled".to_owned(),
        )),
        (ScanEnd::Succeeded, Some(peak)) => Ok(peak),
    }
}

fn sampled_high_water_mark(status_file: &Path) -> Option<u64> {
    fs::read_to_string(status_file).ok().and_then(|status| {
        status
            .lines()
            .find_map(|line| line.strip_prefix("VmHWM:"))
            .and_then(|value| value.trim().trim_end_matches("kB").trim().parse().ok())
    })
}

#[cfg(test)]
mod tests {
    use super::{ScanEnd, peak_of_the_scan};

    #[test]
    fn a_scan_that_failed_is_a_failure_naming_how_it_ended() {
        let failed = ScanEnd::Failed {
            status: "signal: 9 (SIGKILL)".to_owned(),
            stderr: "killed".to_owned(),
        };
        let Err(failure) = peak_of_the_scan(failed, Some(4096)) else {
            panic!("a failed scan gave a measured row");
        };
        assert!(
            failure.0.contains("signal: 9") && failure.0.contains("killed"),
            "{}",
            failure.0
        );
    }

    #[test]
    fn a_scan_with_no_memory_sample_is_a_failure_never_a_zero() {
        assert!(peak_of_the_scan(ScanEnd::Succeeded, None).is_err());
        assert!(matches!(
            peak_of_the_scan(ScanEnd::Succeeded, Some(0)),
            Ok(0)
        ));
        assert!(matches!(
            peak_of_the_scan(ScanEnd::Succeeded, Some(4096)),
            Ok(4096)
        ));
    }
}

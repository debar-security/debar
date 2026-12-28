use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use acceptance::{
    ScratchDirectory, compile, instruction_counter, release_binaries, scratch_directory, write_file,
};
use serde_json::Value;

const MARKS_LOOKED_FOR_IN_EVERY_OBJECT: &str = "\
1:*:3c68746d6c3e:HTML data:CL_TYPE_ANY:CL_TYPE_HTML
1:*:3c736372697074(3e|20|09|0a|0b|0c|0d|2f):HTML data:CL_TYPE_ANY:CL_TYPE_HTML
1:*:4d5a{60-300}50450000:PE:CL_TYPE_ANY:CL_TYPE_MSEXE
1:*:504b0304:ZIP-SFX:CL_TYPE_ANY:CL_TYPE_ZIPSFX
1:*:526172211a0700:RAR-SFX:CL_TYPE_ANY:CL_TYPE_RARSFX
1:*:377abcaf271c:7zip-SFX:CL_TYPE_ANY:CL_TYPE_7ZSFX
1:*:60ea{7}0002:ARJ-SFX:CL_TYPE_ANY:CL_TYPE_ARJSFX
1:*:4d53434600000000:CAB-SFX:CL_TYPE_ANY:CL_TYPE_CABSFX
1:*:255044462d??2e:PDF:CL_TYPE_ANY:CL_TYPE_PDF
";
const PATTERNS: &str = "Test.Absent:0:*:6465626172206d6561737572656d656e74\n";
const INSTRUCTIONS_A_UNIT_STANDS_FOR: u64 = 35;
const MOST_INSTRUCTIONS_A_UNIT_COSTS: u64 = 2 * INSTRUCTIONS_A_UNIT_STANDS_FOR;
const LEAST_INSTRUCTIONS_A_UNIT_COSTS: u64 = 10;
const LEAST_INSTRUCTIONS_WHERE_MOST_OBJECTS_ARE_SMALL: u64 = 5;
const LEAST_INSTRUCTIONS_WHERE_LONG_COPIES_COUNT_AS_ONE: u64 = 1;
const MEASURED_AT_ONCE: usize = 4;
const TWICE_THE_SIZE_COSTS_AT_MOST_TIMES_IN_TENTHS: u64 = 23;

pub struct Shape {
    named: &'static str,
    size: usize,
    least: u64,
    of_size: Box<dyn Fn(usize) -> Vec<u8> + Send + Sync>,
}

impl Shape {
    pub fn new(
        named: &'static str,
        size: usize,
        of_size: impl Fn(usize) -> Vec<u8> + Send + Sync + 'static,
    ) -> Self {
        Self {
            named,
            size,
            least: LEAST_INSTRUCTIONS_A_UNIT_COSTS,
            of_size: Box::new(of_size),
        }
    }

    pub fn mostly_small_objects(self) -> Self {
        Self {
            least: LEAST_INSTRUCTIONS_WHERE_MOST_OBJECTS_ARE_SMALL,
            ..self
        }
    }

    pub fn mostly_copied(self) -> Self {
        Self {
            least: LEAST_INSTRUCTIONS_WHERE_LONG_COPIES_COUNT_AS_ONE,
            ..self
        }
    }
}

pub struct ScannedWhole {
    pub named: String,
    pub room_for_container_reading: Option<u64>,
    pub bytes: Box<dyn Fn() -> Vec<u8> + Send + Sync>,
}

pub fn each_whole_scan_costs_what_it_is_charged(
    test: &str,
    file_types: &str,
    scanned: &[ScannedWhole],
) {
    let (directory, image) = compiled(test, file_types, &[]);
    let next = AtomicUsize::new(0);
    let costs = Mutex::new(Vec::new());
    std::thread::scope(|scope| {
        for _ in 0..MEASURED_AT_ONCE {
            scope.spawn(|| {
                loop {
                    let nth = next.fetch_add(1, Ordering::Relaxed);
                    let Some(scan) = scanned.get(nth) else {
                        break;
                    };
                    let input = directory.join(format!("{nth}"));
                    write_file(&input, &(scan.bytes)()).unwrap();
                    let work = work_to_scan(
                        &image,
                        &input,
                        &directory.join(format!("{nth}-profile")),
                        scan.room_for_container_reading,
                    );
                    std::fs::remove_file(&input).unwrap();
                    let each = work.instructions / work.all_units().max(1);
                    costs.lock().unwrap().push((each, &scan.named));
                }
            });
        }
    });
    let mut costs = costs.into_inner().unwrap();
    costs.sort_unstable();
    for (each, named) in &costs {
        println!("{named}: {each} instructions a unit");
    }
    costs.retain(|(each, _)| *each > MOST_INSTRUCTIONS_A_UNIT_COSTS);
    assert_eq!(costs, []);
}

#[derive(Clone, Copy)]
struct Work {
    instructions: u64,
    units: u64,
    units_of_extra_content: u64,
}

impl Work {
    const fn all_units(&self) -> u64 {
        self.units.saturating_add(self.units_of_extra_content)
    }
}

pub fn each_costs_what_it_is_charged(test: &str, file_types: &str, shapes: &[Shape]) {
    each_costs_what_it_is_charged_under(test, file_types, &[], shapes);
}

pub fn each_costs_what_it_is_charged_under(
    test: &str,
    file_types: &str,
    rules: &[(&str, &str)],
    shapes: &[Shape],
) {
    each_shape_measured(test, file_types, rules, shapes, |shape, measured| {
        let (one, two) = (measured(shape.size), measured(2 * shape.size));
        let units = two.units.saturating_sub(one.units).max(1);
        let each = two.instructions.saturating_sub(one.instructions) / units;
        Priced {
            line: format!(
                "{}: {each} instructions a unit, {units} units more for twice the size",
                shape.named
            ),
            is_fair: (shape.least..=MOST_INSTRUCTIONS_A_UNIT_COSTS).contains(&each),
        }
    });
}

pub fn each_costs_what_it_is_charged_at_doubling_sizes(
    test: &str,
    file_types: &str,
    shapes: &[Shape],
) {
    each_shape_measured(test, file_types, &[], shapes, |shape, measured| {
        let [one, two, four] = [1, 2, 4].map(|times| measured(times * shape.size));
        let more = |smaller: Work, larger: Work| {
            (
                larger.instructions.saturating_sub(smaller.instructions),
                larger
                    .all_units()
                    .saturating_sub(smaller.all_units())
                    .max(1),
            )
        };
        let doubled = [more(one, two), more(two, four)];
        let each = doubled.map(|(instructions, units)| instructions / units);
        let [(first, _), (second, _)] = doubled;
        Priced {
            line: format!(
                "{}: {each:?} instructions a unit for each doubling, {first} then {second} instructions more",
                shape.named
            ),
            is_fair: each
                .iter()
                .all(|each| (shape.least..=MOST_INSTRUCTIONS_A_UNIT_COSTS).contains(each))
                && second * 10 <= first * TWICE_THE_SIZE_COSTS_AT_MOST_TIMES_IN_TENTHS,
        }
    });
}

struct Priced {
    line: String,
    is_fair: bool,
}

fn each_shape_measured(
    test: &str,
    file_types: &str,
    rules: &[(&str, &str)],
    shapes: &[Shape],
    priced: impl Fn(&Shape, &dyn Fn(usize) -> Work) -> Priced + Sync,
) {
    let (directory, image) = compiled(test, file_types, rules);
    let next = AtomicUsize::new(0);
    let mispriced = Mutex::new(Vec::new());
    std::thread::scope(|scope| {
        for _ in 0..MEASURED_AT_ONCE {
            scope.spawn(|| {
                while let Some(shape) = shapes.get(next.fetch_add(1, Ordering::Relaxed)) {
                    let nth = shape.named.replace(' ', "-");
                    let measured = |size: usize| {
                        let input = directory.join(format!("{nth}-{size}"));
                        write_file(&input, &(shape.of_size)(size)).unwrap();
                        let work = work_to_scan(&image, &input, &directory.join(&nth), None);
                        std::fs::remove_file(&input).unwrap();
                        work
                    };
                    let Priced { line, is_fair } = priced(shape, &measured);
                    println!("{line}");
                    if !is_fair {
                        mispriced.lock().unwrap().push(line);
                    }
                }
            });
        }
    });
    assert_eq!(mispriced.into_inner().unwrap(), Vec::<String>::new());
}

fn compiled(test: &str, file_types: &str, rules: &[(&str, &str)]) -> (ScratchDirectory, PathBuf) {
    let directory = scratch_directory(test).unwrap();
    let databases = directory.join("databases");
    std::fs::create_dir(&databases).unwrap();
    let file_types = [file_types, MARKS_LOOKED_FOR_IN_EVERY_OBJECT].concat();
    write_file(&databases.join("types.ftm"), file_types.as_bytes()).unwrap();
    write_file(&databases.join("local.ndb"), PATTERNS.as_bytes()).unwrap();
    for (database, rules) in rules {
        write_file(&databases.join(database), rules.as_bytes()).unwrap();
    }
    let image = compile(&databases, &directory, test).unwrap().image;
    (directory, image)
}

pub fn each_takes_work_in_proportion_to_its_size_under(
    test: &str,
    file_types: &str,
    rules: &[(&str, &str)],
    shapes: &[Shape],
    most_units_a_byte: u64,
) {
    let (directory, image) = compiled(test, file_types, rules);
    for shape in shapes {
        let [one, two, four] = [1, 2, 4].map(|times| {
            let input = directory.join("input");
            write_file(&input, &(shape.of_size)(times * shape.size)).unwrap();
            let bytes = std::fs::metadata(&input).unwrap().len();
            (bytes, units_to_scan(&image, &input))
        });
        let growth = |smaller: (u64, u64), larger: (u64, u64)| {
            (larger.0 - smaller.0, larger.1.saturating_sub(smaller.1))
        };
        let (first_bytes, first_units) = growth(one, two);
        let (bytes, units) = growth(two, four);
        println!(
            "{}: {first_units} units for {first_bytes} bytes more, then {units} for {bytes}",
            shape.named
        );
        assert!(
            units * first_bytes * 10 <= first_units * bytes * 11,
            "{}: work grows faster than the size, {first_units} units for {first_bytes} bytes more, then {units} for {bytes}",
            shape.named
        );
        assert!(
            units <= bytes * most_units_a_byte,
            "{}: {units} units for {bytes} bytes",
            shape.named
        );
    }
}

fn units_to_scan(image: &Path, input: &Path) -> u64 {
    let output = Command::new(&release_binaries().unwrap().debar)
        .args(["measure-scan", "--image"])
        .arg(image)
        .arg("--every-match")
        .arg(input)
        .output()
        .unwrap();
    units_of(&output.stdout, "work_units")
}

fn units_of(measured: &[u8], kind: &str) -> u64 {
    let measured: Value = serde_json::from_slice(measured).unwrap();
    measured[kind].as_u64().unwrap()
}

fn work_to_scan(
    image: &Path,
    input: &Path,
    profile: &Path,
    room_for_container_reading: Option<u64>,
) -> Work {
    let output = instruction_counter("callgrind")
        .arg(format!("--callgrind-out-file={}", profile.display()))
        .arg(&release_binaries().unwrap().debar)
        .args(["measure-scan", "--image"])
        .arg(image)
        .arg("--every-match")
        .args(room_for_container_reading.map(|room| format!("--memory.container-reading={room}B")))
        .arg(input)
        .output()
        .unwrap();
    let counted = std::fs::read_to_string(profile).unwrap();
    let instructions = counted
        .lines()
        .find_map(|line| {
            line.strip_prefix("summary:")
                .or_else(|| line.strip_prefix("totals:"))
        })
        .and_then(|count| count.trim().parse().ok())
        .unwrap();
    Work {
        instructions,
        units: units_of(&output.stdout, "work_units"),
        units_of_extra_content: units_of(&output.stdout, "extra_content_work_units"),
    }
}

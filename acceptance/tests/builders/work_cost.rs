use std::path::Path;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use acceptance::{compile, instruction_counter, release_binaries, scratch_directory, write_file};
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

#[derive(Clone, Copy)]
struct Work {
    instructions: u64,
    units: u64,
}

pub fn each_costs_what_it_is_charged(test: &str, file_types: &str, shapes: &[Shape]) {
    each_costs_what_it_is_charged_with(test, &[], file_types, shapes);
}

pub fn each_costs_what_it_is_charged_with(
    test: &str,
    more_databases: &[(&str, &[u8])],
    file_types: &str,
    shapes: &[Shape],
) {
    let directory = scratch_directory(test).unwrap();
    let databases = directory.join("databases");
    std::fs::create_dir(&databases).unwrap();
    let file_types = [file_types, MARKS_LOOKED_FOR_IN_EVERY_OBJECT].concat();
    write_file(&databases.join("types.ftm"), file_types.as_bytes()).unwrap();
    write_file(&databases.join("local.ndb"), PATTERNS.as_bytes()).unwrap();
    for (name, contents) in more_databases {
        write_file(&databases.join(name), contents).unwrap();
    }
    let image = compile(&databases, &directory, test).unwrap().image;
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
                        let work = work_to_scan(&image, &input, &directory.join(&nth));
                        std::fs::remove_file(&input).unwrap();
                        work
                    };
                    let (one, two) = (measured(shape.size), measured(2 * shape.size));
                    let units = two.units.saturating_sub(one.units).max(1);
                    let each = two.instructions.saturating_sub(one.instructions) / units;
                    let line = format!(
                        "{}: {each} instructions a unit, {units} units more for twice the size",
                        shape.named
                    );
                    println!("{line}");
                    if !(shape.least..=MOST_INSTRUCTIONS_A_UNIT_COSTS).contains(&each) {
                        mispriced.lock().unwrap().push(line);
                    }
                }
            });
        }
    });
    assert_eq!(mispriced.into_inner().unwrap(), Vec::<String>::new());
}

fn work_to_scan(image: &Path, input: &Path, profile: &Path) -> Work {
    let output = instruction_counter("callgrind")
        .arg(format!("--callgrind-out-file={}", profile.display()))
        .arg(&release_binaries().unwrap().debar)
        .args(["measure-scan", "--image"])
        .arg(image)
        .arg("--every-match")
        .arg(input)
        .output()
        .unwrap();
    let measured: Value = serde_json::from_slice(&output.stdout).unwrap();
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
        units: measured["work_units"].as_u64().unwrap(),
    }
}

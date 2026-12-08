use std::io;

const LOAD_WORD_AT: u16 = 0x20;
const JUMP_IF_EQUAL: u16 = 0x15;
const JUMP_IF_AT_LEAST: u16 = 0x35;
const JUMP_IF_GREATER: u16 = 0x25;
const JUMP_IF_ANY_BIT: u16 = 0x45;
const RETURN: u16 = 0x06;

const SYSTEM_CALL_NUMBER_OFFSET: u32 = 0;
const ARCHITECTURE_OFFSET: u32 = 4;
const FIRST_ARGUMENT_LOW_WORD_OFFSET: u32 = 16;
const SECOND_ARGUMENT_LOW_WORD_OFFSET: u32 = 24;
const THIRD_ARGUMENT_LOW_WORD_OFFSET: u32 = 32;

const SET_MODE_FILTER: libc::c_uint = 1;
const FILTER_FLAG_SYNCHRONISE_THREADS: libc::c_ulong = 1;

const KILL_THE_PROCESS: u32 = 0x8000_0000;
const ALLOW: u32 = 0x7fff_0000;
const REFUSE_AS_NOT_PERMITTED: u32 = 0x0005_0000 | 1;
const REFUSE_AS_NOT_EXISTING: u32 = 0x0005_0000 | 0x26;

const HIGHEST_KNOWN_SYSTEM_CALL: u32 = 469;
const OPENING_TO_CREATE_OR_TRUNCATE: u32 = 0o100 | 0o1000 | 0o2000_0000;

#[cfg(target_arch = "x86_64")]
const THIS_ARCHITECTURE: Option<Architecture> = Some(Architecture {
    audit_code: 0xc000_003e,
    first_foreign_number: Some(0x4000_0000),
});
#[cfg(target_arch = "aarch64")]
const THIS_ARCHITECTURE: Option<Architecture> = Some(Architecture {
    audit_code: 0xc000_00b7,
    first_foreign_number: None,
});
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
const THIS_ARCHITECTURE: Option<Architecture> = None;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Need {
    Memory,
    Reading,
    Writing,
    Opening,
    Closing,
    Inspecting,
    Listing,
    Syncing,
    Replacing,
    Seeding,
    Aborting,
    Exiting,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Only {
    Always,
    WithoutCreatingOrTruncating,
    OnThisProcess,
}

const NEEDED_ON_EVERY_ARCHITECTURE: [(libc::c_long, Need, Only); 20] = [
    (libc::SYS_brk, Need::Memory, Only::Always),
    (libc::SYS_mmap, Need::Memory, Only::Always),
    (libc::SYS_munmap, Need::Memory, Only::Always),
    (libc::SYS_mremap, Need::Memory, Only::Always),
    (libc::SYS_read, Need::Reading, Only::Always),
    (libc::SYS_write, Need::Writing, Only::Always),
    (
        libc::SYS_openat,
        Need::Opening,
        Only::WithoutCreatingOrTruncating,
    ),
    (libc::SYS_close, Need::Closing, Only::Always),
    (libc::SYS_statx, Need::Inspecting, Only::Always),
    (libc::SYS_fstat, Need::Inspecting, Only::Always),
    (libc::SYS_newfstatat, Need::Inspecting, Only::Always),
    (libc::SYS_getdents64, Need::Listing, Only::Always),
    (libc::SYS_fsync, Need::Syncing, Only::Always),
    (libc::SYS_renameat, Need::Replacing, Only::Always),
    (libc::SYS_getrandom, Need::Seeding, Only::Always),
    (libc::SYS_rt_sigprocmask, Need::Aborting, Only::Always),
    (libc::SYS_getpid, Need::Aborting, Only::Always),
    (libc::SYS_gettid, Need::Aborting, Only::Always),
    (libc::SYS_tgkill, Need::Aborting, Only::OnThisProcess),
    (libc::SYS_exit_group, Need::Exiting, Only::Always),
];
#[cfg(target_arch = "x86_64")]
const NEEDED_ON_THIS_ARCHITECTURE: [(libc::c_long, Need, Only); 1] =
    [(libc::SYS_rename, Need::Replacing, Only::Always)];
#[cfg(not(target_arch = "x86_64"))]
const NEEDED_ON_THIS_ARCHITECTURE: [(libc::c_long, Need, Only); 0] = [];

const LEAVING_THE_PROCESS_GROUP: [libc::c_long; 2] = [libc::SYS_setsid, libc::SYS_setpgid];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Architecture {
    audit_code: u32,
    first_foreign_number: Option<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Instruction {
    code: u16,
    jump_if_true: u8,
    jump_if_false: u8,
    operand: u32,
}

pub(super) struct SystemCallFilter {
    instructions: Vec<libc::sock_filter>,
}

impl SystemCallFilter {
    pub(super) fn confining(this_process: u32) -> Option<Self> {
        let needed = NEEDED_ON_EVERY_ARCHITECTURE
            .iter()
            .chain(&NEEDED_ON_THIS_ARCHITECTURE)
            .map(|(number, _, only)| Some((u32::try_from(*number).ok()?, *only)))
            .collect::<Option<Vec<_>>>()?;
        Self::on_this_machine(|architecture| allowing_only(architecture, &needed, this_process))
    }

    pub(super) fn keeping_every_process_in_its_group() -> Option<Self> {
        let refused = LEAVING_THE_PROCESS_GROUP
            .iter()
            .map(|number| u32::try_from(*number).ok())
            .collect::<Option<Vec<_>>>()?;
        Self::on_this_machine(|architecture| refusing(architecture, &refused))
    }

    fn on_this_machine(
        program: impl FnOnce(Architecture) -> Option<Vec<Instruction>>,
    ) -> Option<Self> {
        let instructions = program(THIS_ARCHITECTURE?)?
            .into_iter()
            .map(|instruction| libc::sock_filter {
                code: instruction.code,
                jt: instruction.jump_if_true,
                jf: instruction.jump_if_false,
                k: instruction.operand,
            })
            .collect();
        Some(Self { instructions })
    }

    pub(super) fn install_on_every_thread_of_this_process(&self) -> io::Result<()> {
        let program = libc::sock_fprog {
            len: u16::try_from(self.instructions.len())
                .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?,
            filter: self.instructions.as_ptr().cast_mut(),
        };
        // SAFETY: the kernel copies `len` instructions from `filter`, which points into
        // this filter's own vector of exactly that many and lives for the whole call, and
        // writes nothing back; with TSYNC it installs the filter on every thread of this
        // process or, returning a thread's number, on none.
        let installed = unsafe {
            libc::syscall(
                libc::SYS_seccomp,
                SET_MODE_FILTER,
                FILTER_FLAG_SYNCHRONISE_THREADS,
                &raw const program,
            )
        };
        match installed {
            0 => Ok(()),
            refused_by_a_thread if refused_by_a_thread > 0 => {
                Err(io::Error::from_raw_os_error(libc::EBUSY))
            }
            _ => Err(io::Error::last_os_error()),
        }
    }
}

struct Program {
    instructions: Vec<Instruction>,
    pending: Vec<(usize, Target, Branch)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Target {
    Allow,
    Refuse,
    NotExisting,
    CheckingTheOpening,
    CheckingTheProcess,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct Checks {
    opening_at: Option<usize>,
    the_process_at: Option<usize>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Branch {
    IfTrue,
    IfFalse,
}

impl Program {
    fn checking_the_architecture(architecture: Architecture) -> Self {
        Self {
            instructions: vec![
                load(ARCHITECTURE_OFFSET),
                jump(JUMP_IF_EQUAL, architecture.audit_code, 1, 0),
                give(KILL_THE_PROCESS),
                load(SYSTEM_CALL_NUMBER_OFFSET),
            ],
            pending: Vec::new(),
        }
    }

    fn push(&mut self, instruction: Instruction) {
        self.instructions.push(instruction);
    }

    fn jump_to(&mut self, code: u16, compared: u32, target: Target, branch: Branch) {
        self.pending.push((self.instructions.len(), target, branch));
        self.instructions.push(jump(code, compared, 0, 0));
    }

    fn here(&self) -> usize {
        self.instructions.len()
    }

    fn ending_with_the_verdicts(mut self, checks: Checks) -> Option<Vec<Instruction>> {
        let allow_at = self.here();
        self.push(give(ALLOW));
        let refuse_at = self.here();
        self.push(give(REFUSE_AS_NOT_PERMITTED));
        let not_existing_at = self.here();
        self.push(give(REFUSE_AS_NOT_EXISTING));
        for (at, target, branch) in self.pending {
            let to = match target {
                Target::Allow => allow_at,
                Target::Refuse => refuse_at,
                Target::NotExisting => not_existing_at,
                Target::CheckingTheOpening => checks.opening_at?,
                Target::CheckingTheProcess => checks.the_process_at?,
            };
            let distance = u8::try_from(to.checked_sub(at.checked_add(1)?)?).ok()?;
            let instruction = self.instructions.get_mut(at)?;
            match branch {
                Branch::IfTrue => instruction.jump_if_true = distance,
                Branch::IfFalse => instruction.jump_if_false = distance,
            }
        }
        Some(self.instructions)
    }
}

fn allowing_only(
    architecture: Architecture,
    needed: &[(u32, Only)],
    this_process: u32,
) -> Option<Vec<Instruction>> {
    let mut program = Program::checking_the_architecture(architecture);
    if let Some(first_foreign) = architecture.first_foreign_number {
        program.jump_to(
            JUMP_IF_AT_LEAST,
            first_foreign,
            Target::Refuse,
            Branch::IfTrue,
        );
    }
    program.jump_to(
        JUMP_IF_GREATER,
        HIGHEST_KNOWN_SYSTEM_CALL,
        Target::NotExisting,
        Branch::IfTrue,
    );
    for (number, only) in needed {
        let target = match only {
            Only::Always => Target::Allow,
            Only::WithoutCreatingOrTruncating => Target::CheckingTheOpening,
            Only::OnThisProcess => Target::CheckingTheProcess,
        };
        program.jump_to(JUMP_IF_EQUAL, *number, target, Branch::IfTrue);
    }
    program.push(give(REFUSE_AS_NOT_PERMITTED));
    let opening_at = program.here();
    program.push(load(THIRD_ARGUMENT_LOW_WORD_OFFSET));
    program.jump_to(
        JUMP_IF_ANY_BIT,
        OPENING_TO_CREATE_OR_TRUNCATE,
        Target::Refuse,
        Branch::IfTrue,
    );
    program.push(give(ALLOW));
    let the_process_at = program.here();
    program.push(load(FIRST_ARGUMENT_LOW_WORD_OFFSET));
    program.jump_to(JUMP_IF_EQUAL, this_process, Target::Refuse, Branch::IfFalse);
    program.push(load(SECOND_ARGUMENT_LOW_WORD_OFFSET));
    program.jump_to(JUMP_IF_EQUAL, this_process, Target::Allow, Branch::IfTrue);
    program.push(give(REFUSE_AS_NOT_PERMITTED));
    program.ending_with_the_verdicts(Checks {
        opening_at: Some(opening_at),
        the_process_at: Some(the_process_at),
    })
}

fn refusing(architecture: Architecture, refused: &[u32]) -> Option<Vec<Instruction>> {
    let mut program = Program::checking_the_architecture(architecture);
    if let Some(first_foreign) = architecture.first_foreign_number {
        program.jump_to(
            JUMP_IF_AT_LEAST,
            first_foreign,
            Target::Refuse,
            Branch::IfTrue,
        );
    }
    for number in refused {
        program.jump_to(JUMP_IF_EQUAL, *number, Target::Refuse, Branch::IfTrue);
    }
    program.push(give(ALLOW));
    program.ending_with_the_verdicts(Checks::default())
}

const fn load(offset: u32) -> Instruction {
    Instruction {
        code: LOAD_WORD_AT,
        jump_if_true: 0,
        jump_if_false: 0,
        operand: offset,
    }
}

const fn jump(code: u16, compared: u32, if_true: u8, if_false: u8) -> Instruction {
    Instruction {
        code,
        jump_if_true: if_true,
        jump_if_false: if_false,
        operand: compared,
    }
}

const fn give(action: u32) -> Instruction {
    Instruction {
        code: RETURN,
        jump_if_true: 0,
        jump_if_false: 0,
        operand: action,
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects
    )]

    use super::*;

    const X86_64: Architecture = Architecture {
        audit_code: 0xc000_003e,
        first_foreign_number: Some(0x4000_0000),
    };
    const AARCH64: Architecture = Architecture {
        audit_code: 0xc000_00b7,
        first_foreign_number: None,
    };
    const THIS_PROCESS: u32 = 4242;
    const READ: u32 = 0;
    const OPEN: u32 = 257;
    const SIGNAL_A_THREAD: u32 = 234;
    const NEEDED: [(u32, Only); 3] = [
        (READ, Only::Always),
        (OPEN, Only::WithoutCreatingOrTruncating),
        (SIGNAL_A_THREAD, Only::OnThisProcess),
    ];

    fn verdict(program: &[Instruction], architecture: u32, number: u32) -> u32 {
        verdict_with(program, architecture, number, [0; 3])
    }

    fn verdict_with(
        program: &[Instruction],
        architecture: u32,
        number: u32,
        arguments: [u32; 3],
    ) -> u32 {
        let mut accumulator = 0;
        let mut at = 0;
        loop {
            let instruction = program[at];
            at += 1;
            match instruction.code {
                LOAD_WORD_AT => {
                    accumulator = match instruction.operand {
                        SYSTEM_CALL_NUMBER_OFFSET => number,
                        ARCHITECTURE_OFFSET => architecture,
                        FIRST_ARGUMENT_LOW_WORD_OFFSET => arguments[0],
                        SECOND_ARGUMENT_LOW_WORD_OFFSET => arguments[1],
                        THIRD_ARGUMENT_LOW_WORD_OFFSET => arguments[2],
                        other => panic!("loads an unexpected offset {other}"),
                    }
                }
                JUMP_IF_EQUAL | JUMP_IF_AT_LEAST | JUMP_IF_GREATER | JUMP_IF_ANY_BIT => {
                    let holds = match instruction.code {
                        JUMP_IF_EQUAL => accumulator == instruction.operand,
                        JUMP_IF_AT_LEAST => accumulator >= instruction.operand,
                        JUMP_IF_GREATER => accumulator > instruction.operand,
                        _ => accumulator & instruction.operand != 0,
                    };
                    at += usize::from(if holds {
                        instruction.jump_if_true
                    } else {
                        instruction.jump_if_false
                    });
                }
                RETURN => return instruction.operand,
                other => panic!("an unexpected instruction {other:#x}"),
            }
        }
    }

    fn installed(filter: &SystemCallFilter) -> Vec<Instruction> {
        filter
            .instructions
            .iter()
            .map(|installed| Instruction {
                code: installed.code,
                jump_if_true: installed.jt,
                jump_if_false: installed.jf,
                operand: installed.k,
            })
            .collect()
    }

    #[test]
    fn the_confining_filter_allows_only_the_needed_calls() {
        for architecture in [X86_64, AARCH64] {
            let program = allowing_only(architecture, &NEEDED, THIS_PROCESS).unwrap();
            assert_eq!(verdict(&program, architecture.audit_code, READ), ALLOW);
            for unneeded in [1, 2, 41, 59, 101, 256, 258, 452, 469] {
                assert_eq!(
                    verdict(&program, architecture.audit_code, unneeded),
                    REFUSE_AS_NOT_PERMITTED,
                    "{unneeded}"
                );
            }
        }
    }

    #[test]
    fn the_confining_filter_refuses_a_number_no_kernel_it_knows_has_as_not_existing() {
        for architecture in [X86_64, AARCH64] {
            let program = allowing_only(architecture, &NEEDED, THIS_PROCESS).unwrap();
            for unknown in [470, 471, 600, 0x3fff_ffff] {
                assert_eq!(
                    verdict(&program, architecture.audit_code, unknown),
                    REFUSE_AS_NOT_EXISTING
                );
            }
        }
    }

    #[test]
    fn the_confining_filter_opens_files_only_without_creating_or_truncating_them() {
        let program = allowing_only(X86_64, &NEEDED, THIS_PROCESS).unwrap();
        let opening = |flags| verdict_with(&program, X86_64.audit_code, OPEN, [0, 0, flags]);
        for reading_or_writing in [0, 0o2_000_001, 0o2_204_000] {
            assert_eq!(
                opening(reading_or_writing),
                ALLOW,
                "{reading_or_writing:#o}"
            );
        }
        for creating_or_truncating in [0o301, 0o2_000_101, 0o1_001, 0o20_200_002] {
            assert_eq!(
                opening(creating_or_truncating),
                REFUSE_AS_NOT_PERMITTED,
                "{creating_or_truncating:#o}"
            );
        }
    }

    #[test]
    fn the_confining_filter_signals_only_this_process() {
        let program = allowing_only(AARCH64, &NEEDED, THIS_PROCESS).unwrap();
        let signalling = |process, thread| {
            verdict_with(
                &program,
                AARCH64.audit_code,
                SIGNAL_A_THREAD,
                [process, thread, 6],
            )
        };
        assert_eq!(signalling(THIS_PROCESS, THIS_PROCESS), ALLOW);
        assert_eq!(signalling(1, THIS_PROCESS), REFUSE_AS_NOT_PERMITTED);
        assert_eq!(signalling(THIS_PROCESS, 1), REFUSE_AS_NOT_PERMITTED);
        assert_eq!(signalling(1, 1), REFUSE_AS_NOT_PERMITTED);
    }

    #[test]
    fn the_filter_ends_a_process_calling_as_another_architecture() {
        let program = allowing_only(X86_64, &NEEDED, THIS_PROCESS).unwrap();
        assert_eq!(
            verdict(&program, AARCH64.audit_code, READ),
            KILL_THE_PROCESS
        );
        let program = refusing(X86_64, &[112]).unwrap();
        assert_eq!(
            verdict(&program, AARCH64.audit_code, READ),
            KILL_THE_PROCESS
        );
    }

    #[test]
    fn the_confining_filter_refuses_the_numbers_of_a_foreign_calling_convention() {
        let program = allowing_only(X86_64, &NEEDED, THIS_PROCESS).unwrap();
        for foreign in [0x4000_0000, 0x4000_0000 + READ] {
            assert_eq!(
                verdict(&program, X86_64.audit_code, foreign),
                REFUSE_AS_NOT_PERMITTED
            );
        }
    }

    #[test]
    fn the_group_filter_refuses_each_listed_call_and_allows_every_other() {
        for architecture in [X86_64, AARCH64] {
            let program = refusing(architecture, &[109, 112]).unwrap();
            for refused in [109, 112] {
                assert_eq!(
                    verdict(&program, architecture.audit_code, refused),
                    REFUSE_AS_NOT_PERMITTED
                );
            }
            for allowed in [0, 1, 108, 110, 111, 113, 470] {
                assert_eq!(verdict(&program, architecture.audit_code, allowed), ALLOW);
            }
        }
    }

    #[test]
    fn the_group_filter_refuses_the_numbers_of_a_foreign_calling_convention() {
        let program = refusing(X86_64, &[109, 112]).unwrap();
        for foreign in [0x4000_0000, 0x4000_006d, 0x4000_0070, u32::MAX] {
            assert_eq!(
                verdict(&program, X86_64.audit_code, foreign),
                REFUSE_AS_NOT_PERMITTED,
                "{foreign:#x}"
            );
        }
    }

    #[test]
    #[cfg(target_arch = "x86_64")]
    fn this_machine_s_group_filter_refuses_leaving_the_group_by_a_foreign_number() {
        let architecture = THIS_ARCHITECTURE.unwrap();
        let program = installed(&SystemCallFilter::keeping_every_process_in_its_group().unwrap());
        for call in [libc::SYS_setsid, libc::SYS_setpgid] {
            let foreign = 0x4000_0000 | u32::try_from(call).unwrap();
            assert_eq!(
                verdict(&program, architecture.audit_code, foreign),
                REFUSE_AS_NOT_PERMITTED,
                "{foreign:#x}"
            );
        }
    }

    #[test]
    fn a_filter_whose_jumps_would_not_fit_is_not_built() {
        let too_many: Vec<u32> = (0..300).collect();
        assert!(refusing(X86_64, &too_many).is_none());
        let too_many: Vec<(u32, Only)> = (0..300).map(|number| (number, Only::Always)).collect();
        assert!(allowing_only(X86_64, &too_many, THIS_PROCESS).is_none());
    }

    #[test]
    fn each_needed_call_is_listed_once() {
        let mut numbers: Vec<libc::c_long> = NEEDED_ON_EVERY_ARCHITECTURE
            .iter()
            .chain(&NEEDED_ON_THIS_ARCHITECTURE)
            .map(|(number, _, _)| *number)
            .collect();
        let listed = numbers.len();
        numbers.sort_unstable();
        numbers.dedup();
        assert_eq!(numbers.len(), listed);
    }

    #[test]
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    fn this_machine_s_confinement_refuses_calls_that_reach_beyond_the_process_or_its_files() {
        let architecture = THIS_ARCHITECTURE.unwrap();
        let this_process = std::process::id();
        let program = installed(&SystemCallFilter::confining(this_process).unwrap());
        let number = |call: libc::c_long| u32::try_from(call).unwrap();
        let another_process = this_process + 1;
        let refused = [
            (number(452), [0, 0, 0]),
            (number(libc::SYS_msgget), [0, 0, 0]),
            (number(libc::SYS_shmget), [0, 0, 0]),
            (number(libc::SYS_semget), [0, 0, 0]),
            (number(libc::SYS_sched_setaffinity), [another_process, 0, 0]),
            (number(libc::SYS_setpriority), [0, another_process, 0]),
            (number(libc::SYS_ptrace), [0, another_process, 0]),
            (number(libc::SYS_process_vm_writev), [another_process, 0, 0]),
            (number(libc::SYS_kill), [another_process, 9, 0]),
            (
                number(libc::SYS_tgkill),
                [another_process, another_process, 9],
            ),
            (number(libc::SYS_prlimit64), [another_process, 9, 0]),
            (number(libc::SYS_ioctl), [0, 0x4008_6602, 0]),
            (number(libc::SYS_fchmodat), [0, 0, 0]),
            (number(libc::SYS_ftruncate), [0, 0, 0]),
            (number(libc::SYS_openat), [0, 0, 0o1_001]),
            (number(libc::SYS_openat), [0, 0, 0o2_000_301]),
            (number(libc::SYS_openat), [0, 0, 0o20_200_002]),
            (number(libc::SYS_unlinkat), [0, 0, 0]),
            (number(libc::SYS_socket), [0, 0, 0]),
            (number(libc::SYS_execve), [0, 0, 0]),
            (number(libc::SYS_clone3), [0, 0, 0]),
        ];
        for (call, arguments) in refused {
            assert_eq!(
                verdict_with(&program, architecture.audit_code, call, arguments),
                REFUSE_AS_NOT_PERMITTED,
                "{call}"
            );
        }
        assert_eq!(
            verdict(
                &program,
                architecture.audit_code,
                HIGHEST_KNOWN_SYSTEM_CALL + 1
            ),
            REFUSE_AS_NOT_EXISTING
        );
        let allowed = [
            (number(libc::SYS_read), [0, 0, 0]),
            (number(libc::SYS_openat), [0, 0, 0o2_000_001]),
            (number(libc::SYS_tgkill), [this_process, this_process, 6]),
        ];
        for (call, arguments) in allowed {
            assert_eq!(
                verdict_with(&program, architecture.audit_code, call, arguments),
                ALLOW,
                "{call}"
            );
        }
    }

    #[test]
    fn this_machine_has_its_filters() {
        assert!(SystemCallFilter::confining(std::process::id()).is_some());
        assert!(SystemCallFilter::keeping_every_process_in_its_group().is_some());
    }
}

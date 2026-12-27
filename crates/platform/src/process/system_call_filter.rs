use std::io;

use super::confinement::QuestionsRefused;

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
const STARTING_A_THREAD: u32 = 0x0001_0000;
const TRUNCATING: u32 = 0o1000;
const CREATING: u32 = 0o100;
const CREATING_ONLY_ANEW: u32 = 0o200;
const DESCRIPTOR_COMMANDS_A_SCAN_USES: [libc::c_int; 5] = [
    libc::F_DUPFD,
    libc::F_DUPFD_CLOEXEC,
    libc::F_GETFD,
    libc::F_SETFD,
    libc::F_GETFL,
];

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
    Threads,
    Waiting,
    Signals,
    Time,
    Identity,
    MakingAndRemoving,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Only {
    Always,
    WithoutCreatingOrTruncating,
    OnThisProcess,
    WithinThisProcess,
    StartingAThread,
    WithoutTruncatingOrReplacing,
    OnItsOwnDescriptor,
}

const NEEDED_TO_COMPILE_ON_EVERY_ARCHITECTURE: [(libc::c_long, Need, Only); 20] = [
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
const NEEDED_TO_COMPILE_ON_THIS_ARCHITECTURE: [(libc::c_long, Need, Only); 1] =
    [(libc::SYS_rename, Need::Replacing, Only::Always)];
#[cfg(not(target_arch = "x86_64"))]
const NEEDED_TO_COMPILE_ON_THIS_ARCHITECTURE: [(libc::c_long, Need, Only); 0] = [];

const NEEDED_TO_SCAN_ON_EVERY_ARCHITECTURE: [(libc::c_long, Need, Only); 52] = [
    (libc::SYS_brk, Need::Memory, Only::Always),
    (libc::SYS_mmap, Need::Memory, Only::Always),
    (libc::SYS_munmap, Need::Memory, Only::Always),
    (libc::SYS_mremap, Need::Memory, Only::Always),
    (libc::SYS_mprotect, Need::Memory, Only::Always),
    (libc::SYS_madvise, Need::Memory, Only::Always),
    (libc::SYS_mlock, Need::Memory, Only::Always),
    (libc::SYS_munlock, Need::Memory, Only::Always),
    (libc::SYS_read, Need::Reading, Only::Always),
    (libc::SYS_pread64, Need::Reading, Only::Always),
    (libc::SYS_readv, Need::Reading, Only::Always),
    (libc::SYS_lseek, Need::Reading, Only::Always),
    (libc::SYS_write, Need::Writing, Only::Always),
    (libc::SYS_pwrite64, Need::Writing, Only::Always),
    (libc::SYS_writev, Need::Writing, Only::Always),
    (
        libc::SYS_openat,
        Need::Opening,
        Only::WithoutTruncatingOrReplacing,
    ),
    (libc::SYS_fcntl, Need::Opening, Only::OnItsOwnDescriptor),
    (libc::SYS_close, Need::Closing, Only::Always),
    (libc::SYS_statx, Need::Inspecting, Only::Always),
    (libc::SYS_fstat, Need::Inspecting, Only::Always),
    (libc::SYS_newfstatat, Need::Inspecting, Only::Always),
    (libc::SYS_fstatfs, Need::Inspecting, Only::Always),
    (libc::SYS_getdents64, Need::Listing, Only::Always),
    (libc::SYS_fsync, Need::Syncing, Only::Always),
    (libc::SYS_fdatasync, Need::Syncing, Only::Always),
    (libc::SYS_unlinkat, Need::MakingAndRemoving, Only::Always),
    (libc::SYS_clone, Need::Threads, Only::StartingAThread),
    (libc::SYS_set_robust_list, Need::Threads, Only::Always),
    (libc::SYS_rseq, Need::Threads, Only::Always),
    (libc::SYS_sched_getaffinity, Need::Threads, Only::Always),
    (libc::SYS_sched_yield, Need::Threads, Only::Always),
    (libc::SYS_exit, Need::Threads, Only::Always),
    (libc::SYS_futex, Need::Waiting, Only::Always),
    (libc::SYS_nanosleep, Need::Waiting, Only::Always),
    (libc::SYS_clock_nanosleep, Need::Waiting, Only::Always),
    (libc::SYS_sigaltstack, Need::Signals, Only::Always),
    (libc::SYS_rt_sigaction, Need::Signals, Only::Always),
    (libc::SYS_rt_sigreturn, Need::Signals, Only::Always),
    (libc::SYS_restart_syscall, Need::Signals, Only::Always),
    (libc::SYS_clock_gettime, Need::Time, Only::Always),
    (libc::SYS_clock_getres, Need::Time, Only::Always),
    (libc::SYS_gettimeofday, Need::Time, Only::Always),
    (libc::SYS_getuid, Need::Identity, Only::Always),
    (libc::SYS_geteuid, Need::Identity, Only::Always),
    (libc::SYS_getgid, Need::Identity, Only::Always),
    (libc::SYS_getegid, Need::Identity, Only::Always),
    (libc::SYS_getrandom, Need::Seeding, Only::Always),
    (libc::SYS_rt_sigprocmask, Need::Aborting, Only::Always),
    (libc::SYS_getpid, Need::Aborting, Only::Always),
    (libc::SYS_gettid, Need::Aborting, Only::Always),
    (libc::SYS_tgkill, Need::Aborting, Only::WithinThisProcess),
    (libc::SYS_exit_group, Need::Exiting, Only::Always),
];

#[cfg(target_arch = "x86_64")]
const NEEDED_TO_SCAN_ON_THIS_ARCHITECTURE: [(libc::c_long, Need, Only); 1] =
    [(libc::SYS_unlink, Need::MakingAndRemoving, Only::Always)];
#[cfg(not(target_arch = "x86_64"))]
const NEEDED_TO_SCAN_ON_THIS_ARCHITECTURE: [(libc::c_long, Need, Only); 0] = [];

const MISSING_TO_A_SCAN: [libc::c_long; 1] = [libc::SYS_clone3];

const THE_CONFINEMENT_FILTERS: [libc::c_long; 5] = [
    libc::SYS_landlock_create_ruleset,
    libc::SYS_landlock_add_rule,
    libc::SYS_landlock_restrict_self,
    libc::SYS_seccomp,
    libc::SYS_close_range,
];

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
    pub(super) fn confining_a_compile(this_process: u32) -> Option<Self> {
        let needed = numbered(
            NEEDED_TO_COMPILE_ON_EVERY_ARCHITECTURE
                .iter()
                .chain(&NEEDED_TO_COMPILE_ON_THIS_ARCHITECTURE),
        )?;
        Self::on_this_machine(|architecture| {
            allowing_only(architecture, &needed, &[], this_process)
        })
    }

    pub(super) fn confining_a_scan(this_process: u32) -> Option<Self> {
        let needed = numbered(
            NEEDED_TO_SCAN_ON_EVERY_ARCHITECTURE
                .iter()
                .chain(&NEEDED_TO_SCAN_ON_THIS_ARCHITECTURE),
        )?;
        let missing = MISSING_TO_A_SCAN
            .iter()
            .map(|number| u32::try_from(*number).ok())
            .collect::<Option<Vec<_>>>()?;
        Self::on_this_machine(|architecture| {
            allowing_only(architecture, &needed, &missing, this_process)
        })
    }

    pub(super) fn keeping_every_process_in_its_group() -> Option<Self> {
        let refused = LEAVING_THE_PROCESS_GROUP
            .iter()
            .map(|number| u32::try_from(*number).ok())
            .collect::<Option<Vec<_>>>()?;
        Self::on_this_machine(|architecture| refusing(architecture, &refused, Target::Refuse))
    }

    pub(super) fn refusing_the_system_call_filter() -> Option<Self> {
        let refused = [u32::try_from(libc::SYS_seccomp).ok()?];
        Self::on_this_machine(|architecture| refusing(architecture, &refused, Target::Refuse))
    }

    pub(super) fn hiding_the_confinement_filters() -> Option<Self> {
        let hidden = THE_CONFINEMENT_FILTERS
            .iter()
            .map(|number| u32::try_from(*number).ok())
            .collect::<Option<Vec<_>>>()?;
        Self::on_this_machine(|architecture| refusing(architecture, &hidden, Target::NotExisting))
    }

    pub(super) fn refusing_questions_to_a_filesystem(refused: QuestionsRefused) -> Option<Self> {
        let statx = u32::try_from(libc::SYS_statx).ok()?;
        match refused {
            QuestionsRefused::ThoseThatMayWait => {
                Self::refusing_to_wait_for_a_filesystem_s_answer()
            }
            QuestionsRefused::StatxAsNotExisting => Self::on_this_machine(|architecture| {
                refusing(architecture, &[statx], Target::NotExisting)
            }),
            QuestionsRefused::StatxAsNotPermitted => Self::on_this_machine(|architecture| {
                refusing(architecture, &[statx], Target::Refuse)
            }),
        }
    }

    fn refusing_to_wait_for_a_filesystem_s_answer() -> Option<Self> {
        let answering = [libc::SYS_fstat, libc::SYS_newfstatat]
            .iter()
            .map(|number| u32::try_from(*number).ok())
            .collect::<Option<Vec<_>>>()?;
        let answering_unless_told_not_to_wait = u32::try_from(libc::SYS_statx).ok()?;
        let not_waiting = u32::try_from(libc::AT_STATX_DONT_SYNC).ok()?;
        Self::on_this_machine(|architecture| {
            let mut program = Program::checking_the_architecture(architecture);
            for number in answering {
                program.jump_to(JUMP_IF_EQUAL, number, Target::Refuse, Branch::IfTrue);
            }
            program.jump_to(
                JUMP_IF_EQUAL,
                answering_unless_told_not_to_wait,
                Target::Allow,
                Branch::IfFalse,
            );
            program.push(load(THIRD_ARGUMENT_LOW_WORD_OFFSET));
            program.jump_to(
                JUMP_IF_ANY_BIT,
                not_waiting,
                Target::Refuse,
                Branch::IfFalse,
            );
            program.ending_with_the_verdicts(Checks::default())
        })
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
    CheckingTheProcessAlone,
    CheckingTheThread,
    CheckingTheCreation,
    CheckingTheDescriptorCommand,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct Checks {
    opening: Option<usize>,
    the_process: Option<usize>,
    the_process_alone: Option<usize>,
    the_thread: Option<usize>,
    the_creation: Option<usize>,
    descriptor_command: Option<usize>,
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
                Target::CheckingTheOpening => checks.opening?,
                Target::CheckingTheProcess => checks.the_process?,
                Target::CheckingTheProcessAlone => checks.the_process_alone?,
                Target::CheckingTheThread => checks.the_thread?,
                Target::CheckingTheCreation => checks.the_creation?,
                Target::CheckingTheDescriptorCommand => checks.descriptor_command?,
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

fn numbered<'listed>(
    listed: impl Iterator<Item = &'listed (libc::c_long, Need, Only)>,
) -> Option<Vec<(u32, Only)>> {
    listed
        .map(|(number, _, only)| Some((u32::try_from(*number).ok()?, *only)))
        .collect()
}

fn allowing_only(
    architecture: Architecture,
    needed: &[(u32, Only)],
    missing: &[u32],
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
    for number in missing {
        program.jump_to(JUMP_IF_EQUAL, *number, Target::NotExisting, Branch::IfTrue);
    }
    for (number, only) in needed {
        let target = match only {
            Only::Always => Target::Allow,
            Only::WithoutCreatingOrTruncating => Target::CheckingTheOpening,
            Only::OnThisProcess => Target::CheckingTheProcess,
            Only::WithinThisProcess => Target::CheckingTheProcessAlone,
            Only::StartingAThread => Target::CheckingTheThread,
            Only::WithoutTruncatingOrReplacing => Target::CheckingTheCreation,
            Only::OnItsOwnDescriptor => Target::CheckingTheDescriptorCommand,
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
    let the_process_alone_at = program.here();
    program.push(load(FIRST_ARGUMENT_LOW_WORD_OFFSET));
    program.jump_to(JUMP_IF_EQUAL, this_process, Target::Allow, Branch::IfTrue);
    program.push(give(REFUSE_AS_NOT_PERMITTED));
    let the_thread_at = program.here();
    program.push(load(FIRST_ARGUMENT_LOW_WORD_OFFSET));
    program.jump_to(
        JUMP_IF_ANY_BIT,
        STARTING_A_THREAD,
        Target::Allow,
        Branch::IfTrue,
    );
    program.push(give(REFUSE_AS_NOT_PERMITTED));
    let the_creation_at = program.here();
    program.push(load(THIRD_ARGUMENT_LOW_WORD_OFFSET));
    program.jump_to(JUMP_IF_ANY_BIT, TRUNCATING, Target::Refuse, Branch::IfTrue);
    program.jump_to(JUMP_IF_ANY_BIT, CREATING, Target::Allow, Branch::IfFalse);
    program.jump_to(
        JUMP_IF_ANY_BIT,
        CREATING_ONLY_ANEW,
        Target::Allow,
        Branch::IfTrue,
    );
    program.push(give(REFUSE_AS_NOT_PERMITTED));
    let descriptor_command_at = program.here();
    program.push(load(SECOND_ARGUMENT_LOW_WORD_OFFSET));
    for command in DESCRIPTOR_COMMANDS_A_SCAN_USES {
        program.jump_to(
            JUMP_IF_EQUAL,
            u32::try_from(command).ok()?,
            Target::Allow,
            Branch::IfTrue,
        );
    }
    program.push(give(REFUSE_AS_NOT_PERMITTED));
    program.ending_with_the_verdicts(Checks {
        opening: Some(opening_at),
        the_process: Some(the_process_at),
        the_process_alone: Some(the_process_alone_at),
        the_thread: Some(the_thread_at),
        the_creation: Some(the_creation_at),
        descriptor_command: Some(descriptor_command_at),
    })
}

fn refusing(
    architecture: Architecture,
    refused: &[u32],
    verdict: Target,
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
    for number in refused {
        program.jump_to(JUMP_IF_EQUAL, *number, verdict, Branch::IfTrue);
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
    const LOCK_EXCLUSIVELY: u32 = 2;
    const LOCK_SHARED_WITHOUT_WAITING: u32 = 1 | 4;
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
            let program = allowing_only(architecture, &NEEDED, &[], THIS_PROCESS).unwrap();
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
            let program = allowing_only(architecture, &NEEDED, &[], THIS_PROCESS).unwrap();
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
        let program = allowing_only(X86_64, &NEEDED, &[], THIS_PROCESS).unwrap();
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
        let program = allowing_only(AARCH64, &NEEDED, &[], THIS_PROCESS).unwrap();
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
        let program = allowing_only(X86_64, &NEEDED, &[], THIS_PROCESS).unwrap();
        assert_eq!(
            verdict(&program, AARCH64.audit_code, READ),
            KILL_THE_PROCESS
        );
        let program = refusing(X86_64, &[112], Target::Refuse).unwrap();
        assert_eq!(
            verdict(&program, AARCH64.audit_code, READ),
            KILL_THE_PROCESS
        );
    }

    #[test]
    fn the_confining_filter_refuses_the_numbers_of_a_foreign_calling_convention() {
        let program = allowing_only(X86_64, &NEEDED, &[], THIS_PROCESS).unwrap();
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
            let program = refusing(architecture, &[109, 112], Target::Refuse).unwrap();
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
        let program = refusing(X86_64, &[109, 112], Target::Refuse).unwrap();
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

    const SIGNALLING_AN_OWNER_THREAD: u32 = 15;
    const CHOOSING_THE_OWNER_S_SIGNAL: u32 = 10;
    const CLONE: u32 = 220;
    const CLONE3: u32 = 435;
    const STARTING_A_PROCESS: u32 = 0x11;
    const STARTING_A_THREAD_AS_THE_C_LIBRARY_DOES: u32 = 0x003d_0f00;

    #[test]
    fn a_filter_starts_threads_only_and_refuses_every_other_clone() {
        let needed = [(CLONE, Only::StartingAThread)];
        let program = allowing_only(AARCH64, &needed, &[CLONE3], THIS_PROCESS).unwrap();
        let cloning = |flags| verdict_with(&program, AARCH64.audit_code, CLONE, [flags, 0, 0]);
        assert_eq!(cloning(STARTING_A_THREAD_AS_THE_C_LIBRARY_DOES), ALLOW);
        for not_a_thread in [STARTING_A_PROCESS, 0, 0x0000_4111, 0x0001_0000 - 1] {
            assert_eq!(
                cloning(not_a_thread),
                REFUSE_AS_NOT_PERMITTED,
                "{not_a_thread:#x}"
            );
        }
        assert_eq!(
            verdict(&program, AARCH64.audit_code, CLONE3),
            REFUSE_AS_NOT_EXISTING
        );
    }

    #[test]
    fn a_filter_signals_any_thread_of_this_process_and_no_other_process() {
        let needed = [(SIGNAL_A_THREAD, Only::WithinThisProcess)];
        let program = allowing_only(X86_64, &needed, &[], THIS_PROCESS).unwrap();
        let signalling = |process, thread| {
            verdict_with(
                &program,
                X86_64.audit_code,
                SIGNAL_A_THREAD,
                [process, thread, 6],
            )
        };
        assert_eq!(signalling(THIS_PROCESS, THIS_PROCESS), ALLOW);
        assert_eq!(signalling(THIS_PROCESS, THIS_PROCESS + 7), ALLOW);
        assert_eq!(signalling(1, THIS_PROCESS), REFUSE_AS_NOT_PERMITTED);
        assert_eq!(signalling(1, 1), REFUSE_AS_NOT_PERMITTED);
    }

    #[test]
    fn the_hiding_filter_answers_each_listed_call_as_not_existing() {
        for architecture in [X86_64, AARCH64] {
            let program = refusing(architecture, &[444, 445], Target::NotExisting).unwrap();
            for hidden in [444, 445] {
                assert_eq!(
                    verdict(&program, architecture.audit_code, hidden),
                    REFUSE_AS_NOT_EXISTING
                );
            }
            for allowed in [0, 59, 446] {
                assert_eq!(verdict(&program, architecture.audit_code, allowed), ALLOW);
            }
        }
    }

    #[test]
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    fn this_machine_s_scan_filter_refuses_programs_sockets_and_reaching_other_processes() {
        let architecture = THIS_ARCHITECTURE.unwrap();
        let this_process = std::process::id();
        let program = installed(&SystemCallFilter::confining_a_scan(this_process).unwrap());
        let number = |call: libc::c_long| u32::try_from(call).unwrap();
        let another_process = this_process + 1;
        let refused = [
            (number(libc::SYS_execve), [0, 0, 0]),
            (number(libc::SYS_execveat), [0, 0, 0]),
            (number(libc::SYS_clone), [STARTING_A_PROCESS, 0, 0]),
            (number(libc::SYS_socket), [2, 1, 0]),
            (number(libc::SYS_socketpair), [1, 1, 0]),
            (number(libc::SYS_connect), [0, 0, 0]),
            (number(libc::SYS_bind), [0, 0, 0]),
            (number(libc::SYS_io_uring_setup), [0, 0, 0]),
            (number(libc::SYS_ptrace), [0, another_process, 0]),
            (number(libc::SYS_process_vm_writev), [another_process, 0, 0]),
            (number(libc::SYS_kill), [another_process, 9, 0]),
            (
                number(libc::SYS_tgkill),
                [another_process, another_process, 9],
            ),
            (number(libc::SYS_prctl), [0, 0, 0]),
            (number(libc::SYS_ioctl), [0, 0x4008_6602, 0]),
            (number(libc::SYS_fchmodat), [0, 0, 0]),
            (number(libc::SYS_fchownat), [0, 0, 0]),
            (number(libc::SYS_fchmod), [0, 0o700, 0]),
            (number(libc::SYS_openat), [0, 0, 0o1_000]),
            (number(libc::SYS_openat), [0, 0, 0o1_102]),
            (number(libc::SYS_openat), [0, 0, 0o1_302]),
            (number(libc::SYS_openat), [0, 0, 0o102]),
            (number(libc::SYS_openat), [0, 0, 0o2_000_101]),
            (number(libc::SYS_truncate), [0, 0, 0]),
            (number(libc::SYS_ftruncate), [0, 0, 0]),
            (number(libc::SYS_fallocate), [0, 0, 0]),
            (number(libc::SYS_flock), [3, LOCK_EXCLUSIVELY, 0]),
            (number(libc::SYS_flock), [3, LOCK_SHARED_WITHOUT_WAITING, 0]),
            (number(libc::SYS_mkdirat), [0, 0, 0]),
            (number(libc::SYS_renameat2), [0, 0, 0]),
            (number(libc::SYS_linkat), [0, 0, 0]),
            (number(libc::SYS_symlinkat), [0, 0, 0]),
            (number(libc::SYS_mount), [0, 0, 0]),
            (number(libc::SYS_bpf), [0, 0, 0]),
            (number(libc::SYS_memfd_create), [0, 0, 0]),
            (number(libc::SYS_statfs), [0, 0, 0]),
            (number(libc::SYS_readlinkat), [0, 0, 0]),
            (number(libc::SYS_landlock_create_ruleset), [0, 0, 0]),
            (number(libc::SYS_seccomp), [0, 0, 0]),
        ];
        for (call, arguments) in refused {
            assert_eq!(
                verdict_with(&program, architecture.audit_code, call, arguments),
                REFUSE_AS_NOT_PERMITTED,
                "{call}: {arguments:?}"
            );
        }
        assert_eq!(
            verdict(&program, architecture.audit_code, number(libc::SYS_clone3)),
            REFUSE_AS_NOT_EXISTING
        );
        let allowed = [
            (number(libc::SYS_read), [0, 0, 0]),
            (number(libc::SYS_fstatfs), [0, 0, 0]),
            (number(libc::SYS_openat), [0, 0, 0o2_020_302]),
            (
                number(libc::SYS_clone),
                [STARTING_A_THREAD_AS_THE_C_LIBRARY_DOES, 0, 0],
            ),
            (number(libc::SYS_tgkill), [this_process, another_process, 6]),
            (number(libc::SYS_openat), [0, 0, 0o2_000_302]),
            (number(libc::SYS_openat), [0, 0, 0o20_200_002]),
            (number(libc::SYS_openat), [0, 0, 0o2_000_000]),
        ];
        for (call, arguments) in allowed {
            assert_eq!(
                verdict_with(&program, architecture.audit_code, call, arguments),
                ALLOW,
                "{call}: {arguments:?}"
            );
        }
    }

    #[test]
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    fn this_machine_s_scan_filter_lets_a_descriptor_command_reach_only_that_descriptor() {
        let architecture = THIS_ARCHITECTURE.unwrap();
        let this_process = std::process::id();
        let program = installed(&SystemCallFilter::confining_a_scan(this_process).unwrap());
        let another_process = this_process + 1;
        let command = |command: libc::c_int| u32::try_from(command).unwrap();
        let controlling = |arguments| {
            verdict_with(
                &program,
                architecture.audit_code,
                u32::try_from(libc::SYS_fcntl).unwrap(),
                arguments,
            )
        };
        let reaching_beyond_its_descriptor = [
            [1, command(libc::F_SETOWN), another_process],
            [1, SIGNALLING_AN_OWNER_THREAD, 0],
            [1, CHOOSING_THE_OWNER_S_SIGNAL, 9],
            [1, command(libc::F_SETFL), command(libc::O_ASYNC)],
            [3, command(libc::F_SETLEASE), command(libc::F_RDLCK)],
            [3, command(libc::F_NOTIFY), 0],
            [3, command(libc::F_SETLK), 0],
            [3, command(libc::F_SETLKW), 0],
            [3, command(libc::F_OFD_SETLK), 0],
            [3, command(libc::F_OFD_SETLKW), 0],
            [1, command(libc::F_SETPIPE_SZ), 1 << 20],
            [3, command(libc::F_ADD_SEALS), 0],
        ];
        for arguments in reaching_beyond_its_descriptor {
            assert_eq!(
                controlling(arguments),
                REFUSE_AS_NOT_PERMITTED,
                "{arguments:?}"
            );
        }
        for allowed in [
            libc::F_DUPFD,
            libc::F_DUPFD_CLOEXEC,
            libc::F_GETFD,
            libc::F_SETFD,
            libc::F_GETFL,
        ] {
            assert_eq!(controlling([3, command(allowed), 3]), ALLOW, "{allowed}");
        }
    }

    #[test]
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    fn this_machine_s_scan_filter_refuses_every_descriptor_command_but_the_five_a_scan_uses() {
        let architecture = THIS_ARCHITECTURE.unwrap();
        let program = installed(&SystemCallFilter::confining_a_scan(std::process::id()).unwrap());
        let used: Vec<u32> = DESCRIPTOR_COMMANDS_A_SCAN_USES
            .iter()
            .map(|command| u32::try_from(*command).unwrap())
            .collect();
        let fcntl = u32::try_from(libc::SYS_fcntl).unwrap();
        let every_command = (0..=1100_u32).flat_map(|command| {
            [
                command,
                command | 0x8000_0000,
                command | 0x0001_0000,
                command | 0x0400_0000,
            ]
        });
        for command in every_command.chain([u32::MAX]) {
            let expected = if used.contains(&command) {
                ALLOW
            } else {
                REFUSE_AS_NOT_PERMITTED
            };
            assert_eq!(
                verdict_with(&program, architecture.audit_code, fcntl, [3, command, 0]),
                expected,
                "{command:#x}"
            );
        }
    }

    #[test]
    fn a_filter_whose_jumps_would_not_fit_is_not_built() {
        let too_many: Vec<u32> = (0..300).collect();
        assert!(refusing(X86_64, &too_many, Target::Refuse).is_none());
        let too_many: Vec<(u32, Only)> = (0..300).map(|number| (number, Only::Always)).collect();
        assert!(allowing_only(X86_64, &too_many, &[], THIS_PROCESS).is_none());
    }

    #[test]
    fn each_needed_call_is_listed_once() {
        let compiling = NEEDED_TO_COMPILE_ON_EVERY_ARCHITECTURE
            .iter()
            .chain(&NEEDED_TO_COMPILE_ON_THIS_ARCHITECTURE);
        let scanning = NEEDED_TO_SCAN_ON_EVERY_ARCHITECTURE
            .iter()
            .chain(&NEEDED_TO_SCAN_ON_THIS_ARCHITECTURE);
        for listed in [compiling.collect::<Vec<_>>(), scanning.collect()] {
            let mut numbers: Vec<libc::c_long> =
                listed.iter().map(|(number, _, _)| *number).collect();
            let count = numbers.len();
            numbers.sort_unstable();
            numbers.dedup();
            assert_eq!(numbers.len(), count);
        }
    }

    #[test]
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    fn this_machine_s_confinement_refuses_calls_that_reach_beyond_the_process_or_its_files() {
        let architecture = THIS_ARCHITECTURE.unwrap();
        let this_process = std::process::id();
        let program = installed(&SystemCallFilter::confining_a_compile(this_process).unwrap());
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

    #[cfg(target_arch = "x86_64")]
    const REMOVING_A_FILE: [u32; 2] = [87, 263];
    #[cfg(target_arch = "x86_64")]
    const MAKING_A_DIRECTORY_OR_RENAMING: [u32; 5] = [82, 83, 258, 264, 316];
    #[cfg(target_arch = "aarch64")]
    const REMOVING_A_FILE: [u32; 1] = [35];
    #[cfg(target_arch = "aarch64")]
    const MAKING_A_DIRECTORY_OR_RENAMING: [u32; 3] = [34, 38, 276];

    #[test]
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    fn a_confined_scan_removes_a_file_by_each_call_its_architecture_offers_and_renames_nothing() {
        let architecture = THIS_ARCHITECTURE.unwrap();
        let program = installed(&SystemCallFilter::confining_a_scan(std::process::id()).unwrap());
        for removing in REMOVING_A_FILE {
            assert_eq!(
                verdict(&program, architecture.audit_code, removing),
                ALLOW,
                "{removing}"
            );
        }
        for refused in MAKING_A_DIRECTORY_OR_RENAMING {
            assert_eq!(
                verdict(&program, architecture.audit_code, refused),
                REFUSE_AS_NOT_PERMITTED,
                "{refused}"
            );
        }
    }

    #[test]
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    fn only_the_confining_filters_refuse_making_a_directory() {
        let architecture = THIS_ARCHITECTURE.unwrap();
        let making_a_directory = u32::try_from(libc::SYS_mkdirat).unwrap();
        let this_process = std::process::id();
        for confining in [
            SystemCallFilter::confining_a_scan(this_process),
            SystemCallFilter::confining_a_compile(this_process),
        ] {
            let program = installed(&confining.unwrap());
            assert_eq!(
                verdict(&program, architecture.audit_code, making_a_directory),
                REFUSE_AS_NOT_PERMITTED
            );
        }
        for not_confining in [
            SystemCallFilter::refusing_the_system_call_filter(),
            SystemCallFilter::hiding_the_confinement_filters(),
            SystemCallFilter::keeping_every_process_in_its_group(),
        ] {
            let program = installed(&not_confining.unwrap());
            assert_eq!(
                verdict(&program, architecture.audit_code, making_a_directory),
                ALLOW
            );
        }
    }

    #[test]
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    fn the_filter_against_waiting_for_a_filesystem_lets_only_what_does_not_wait_ask() {
        let architecture = THIS_ARCHITECTURE.unwrap();
        let program =
            installed(&SystemCallFilter::refusing_to_wait_for_a_filesystem_s_answer().unwrap());
        let asking = |call: libc::c_long, flags: libc::c_int| {
            verdict_with(
                &program,
                architecture.audit_code,
                u32::try_from(call).unwrap(),
                [0, 0, u32::try_from(flags).unwrap()],
            )
        };
        for (call, flags, expected) in [
            (libc::SYS_fstat, 0, REFUSE_AS_NOT_PERMITTED),
            (libc::SYS_newfstatat, 0, REFUSE_AS_NOT_PERMITTED),
            (
                libc::SYS_statx,
                libc::AT_EMPTY_PATH,
                REFUSE_AS_NOT_PERMITTED,
            ),
            (
                libc::SYS_statx,
                libc::AT_EMPTY_PATH | libc::AT_STATX_DONT_SYNC,
                ALLOW,
            ),
            (libc::SYS_openat, 0, ALLOW),
        ] {
            assert_eq!(asking(call, flags), expected, "{call}: {flags:#x}");
        }
    }

    #[test]
    fn this_machine_has_its_filters() {
        assert!(SystemCallFilter::confining_a_compile(std::process::id()).is_some());
        assert!(SystemCallFilter::confining_a_scan(std::process::id()).is_some());
        assert!(SystemCallFilter::keeping_every_process_in_its_group().is_some());
        assert!(SystemCallFilter::hiding_the_confinement_filters().is_some());
    }
}

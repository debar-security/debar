use std::io;

const LOAD_WORD_AT: u16 = 0x20;
const JUMP_IF_EQUAL: u16 = 0x15;
const JUMP_IF_AT_LEAST: u16 = 0x35;
const JUMP_IF_GREATER: u16 = 0x25;
const RETURN: u16 = 0x06;

const INSTRUCTIONS_BEFORE_THE_CHECKS: usize = 4;
const SYSTEM_CALL_NUMBER_OFFSET: u32 = 0;
const ARCHITECTURE_OFFSET: u32 = 4;
const FIRST_ARGUMENT_LOW_WORD_OFFSET: u32 = 16;
const SECOND_ARGUMENT_LOW_WORD_OFFSET: u32 = 24;
const THE_CALLING_PROCESS: u32 = 0;

const SET_MODE_FILTER: libc::c_uint = 1;
const FILTER_FLAG_SYNCHRONISE_THREADS: libc::c_ulong = 1;

const KILL_THE_PROCESS: u32 = 0x8000_0000;
const ALLOW: u32 = 0x7fff_0000;
const REFUSE_AS_NOT_PERMITTED: u32 = 0x0005_0000 | 1;
const REFUSE_AS_NOT_EXISTING: u32 = 0x0005_0000 | 0x26;

const FCHMODAT2: libc::c_long = 452;
const SETXATTRAT: libc::c_long = 463;
const REMOVEXATTRAT: libc::c_long = 466;
const FILE_SETATTR: libc::c_long = 469;
const HIGHEST_REVIEWED_SYSTEM_CALL: u32 = 469;

const SET_INODE_FLAGS: u32 = 0x4008_6602;
const SET_INODE_FLAGS_OF_32_BITS: u32 = 0x4004_6602;
const SET_EXTENDED_INODE_ATTRIBUTES: u32 = 0x401c_5820;
const SET_INODE_VERSION: u32 = 0x4008_7602;
const REFUSED_IOCTL_REQUESTS: [u32; 4] = [
    SET_INODE_FLAGS,
    SET_INODE_FLAGS_OF_32_BITS,
    SET_EXTENDED_INODE_ATTRIBUTES,
    SET_INODE_VERSION,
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

#[cfg(target_arch = "x86_64")]
const REFUSED_SYSTEM_CALLS: [libc::c_long; 29] = [
    libc::SYS_socket,
    libc::SYS_socketpair,
    libc::SYS_execve,
    libc::SYS_execveat,
    libc::SYS_io_uring_setup,
    libc::SYS_ptrace,
    libc::SYS_process_vm_readv,
    libc::SYS_process_vm_writev,
    libc::SYS_fchmod,
    libc::SYS_fchmodat,
    libc::SYS_fchown,
    libc::SYS_fchownat,
    libc::SYS_setxattr,
    libc::SYS_lsetxattr,
    libc::SYS_fsetxattr,
    libc::SYS_removexattr,
    libc::SYS_lremovexattr,
    libc::SYS_fremovexattr,
    libc::SYS_utimensat,
    FCHMODAT2,
    SETXATTRAT,
    REMOVEXATTRAT,
    FILE_SETATTR,
    libc::SYS_chmod,
    libc::SYS_chown,
    libc::SYS_lchown,
    libc::SYS_utime,
    libc::SYS_utimes,
    libc::SYS_futimesat,
];
#[cfg(target_arch = "aarch64")]
const REFUSED_SYSTEM_CALLS: [libc::c_long; 23] = [
    libc::SYS_socket,
    libc::SYS_socketpair,
    libc::SYS_execve,
    libc::SYS_execveat,
    libc::SYS_io_uring_setup,
    libc::SYS_ptrace,
    libc::SYS_process_vm_readv,
    libc::SYS_process_vm_writev,
    libc::SYS_fchmod,
    libc::SYS_fchmodat,
    libc::SYS_fchown,
    libc::SYS_fchownat,
    libc::SYS_setxattr,
    libc::SYS_lsetxattr,
    libc::SYS_fsetxattr,
    libc::SYS_removexattr,
    libc::SYS_lremovexattr,
    libc::SYS_fremovexattr,
    libc::SYS_utimensat,
    FCHMODAT2,
    SETXATTRAT,
    REMOVEXATTRAT,
    FILE_SETATTR,
];
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
const REFUSED_SYSTEM_CALLS: [libc::c_long; 0] = [];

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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Rules<'a> {
    refused: &'a [u32],
    unreviewed_above: Option<u32>,
    refused_requests: Option<(u32, &'a [u32])>,
    only_on_the_calling_process: Option<u32>,
}

pub(super) struct SystemCallFilter {
    instructions: Vec<libc::sock_filter>,
}

impl SystemCallFilter {
    pub(super) fn for_this_machine() -> Option<Self> {
        let refused = numbers(&REFUSED_SYSTEM_CALLS)?;
        let ioctl = u32::try_from(libc::SYS_ioctl).ok()?;
        let resource_limits = u32::try_from(libc::SYS_prlimit64).ok()?;
        Self::on_this_machine(Rules {
            refused: &refused,
            unreviewed_above: Some(HIGHEST_REVIEWED_SYSTEM_CALL),
            refused_requests: Some((ioctl, &REFUSED_IOCTL_REQUESTS)),
            only_on_the_calling_process: Some(resource_limits),
        })
    }

    pub(super) fn keeping_every_process_in_its_group() -> Option<Self> {
        let refused = numbers(&LEAVING_THE_PROCESS_GROUP)?;
        Self::on_this_machine(Rules {
            refused: &refused,
            unreviewed_above: None,
            refused_requests: None,
            only_on_the_calling_process: None,
        })
    }

    fn on_this_machine(rules: Rules<'_>) -> Option<Self> {
        let instructions = filtering(THIS_ARCHITECTURE?, rules)?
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

fn numbers(system_calls: &[libc::c_long]) -> Option<Vec<u32>> {
    system_calls
        .iter()
        .map(|number| u32::try_from(*number).ok())
        .collect()
}

fn filtering(architecture: Architecture, rules: Rules<'_>) -> Option<Vec<Instruction>> {
    let checks = usize::from(architecture.first_foreign_number.is_some())
        .checked_add(usize::from(rules.unreviewed_above.is_some()))?
        .checked_add(usize::from(rules.refused_requests.is_some()))?
        .checked_add(usize::from(rules.only_on_the_calling_process.is_some()))?
        .checked_add(rules.refused.len())?;
    let allow_at = INSTRUCTIONS_BEFORE_THE_CHECKS.checked_add(checks)?;
    let request_check_at = allow_at.checked_add(1)?;
    let request_check_length = match rules.refused_requests {
        Some((_, requests)) => requests.len().checked_add(2)?,
        None => 0,
    };
    let caller_check_at = request_check_at.checked_add(request_check_length)?;
    let caller_check_length = if rules.only_on_the_calling_process.is_some() {
        3
    } else {
        0
    };
    let refuse_at = caller_check_at.checked_add(caller_check_length)?;
    let not_existing_at = refuse_at.checked_add(1)?;
    let distance =
        |from: usize, to: usize| u8::try_from(to.checked_sub(from.checked_add(1)?)?).ok();

    let mut instructions = vec![
        load(ARCHITECTURE_OFFSET),
        jump(JUMP_IF_EQUAL, architecture.audit_code, 1, 0),
        give(KILL_THE_PROCESS),
        load(SYSTEM_CALL_NUMBER_OFFSET),
    ];
    if let Some(first_foreign) = architecture.first_foreign_number {
        let to_refuse = distance(instructions.len(), refuse_at)?;
        instructions.push(jump(JUMP_IF_AT_LEAST, first_foreign, to_refuse, 0));
    }
    if let Some(highest) = rules.unreviewed_above {
        let to_not_existing = distance(instructions.len(), not_existing_at)?;
        instructions.push(jump(JUMP_IF_GREATER, highest, to_not_existing, 0));
    }
    if let Some((system_call, _)) = rules.refused_requests {
        let to_request_check = distance(instructions.len(), request_check_at)?;
        instructions.push(jump(JUMP_IF_EQUAL, system_call, to_request_check, 0));
    }
    if let Some(system_call) = rules.only_on_the_calling_process {
        let to_caller_check = distance(instructions.len(), caller_check_at)?;
        instructions.push(jump(JUMP_IF_EQUAL, system_call, to_caller_check, 0));
    }
    for number in rules.refused {
        let to_refuse = distance(instructions.len(), refuse_at)?;
        instructions.push(jump(JUMP_IF_EQUAL, *number, to_refuse, 0));
    }
    instructions.push(give(ALLOW));
    if let Some((_, requests)) = rules.refused_requests {
        instructions.push(load(SECOND_ARGUMENT_LOW_WORD_OFFSET));
        for request in requests {
            let to_refuse = distance(instructions.len(), refuse_at)?;
            instructions.push(jump(JUMP_IF_EQUAL, *request, to_refuse, 0));
        }
        instructions.push(give(ALLOW));
    }
    if rules.only_on_the_calling_process.is_some() {
        instructions.push(load(FIRST_ARGUMENT_LOW_WORD_OFFSET));
        let to_refuse = distance(instructions.len(), refuse_at)?;
        instructions.push(jump(JUMP_IF_EQUAL, THE_CALLING_PROCESS, 0, to_refuse));
        instructions.push(give(ALLOW));
    }
    instructions.push(give(REFUSE_AS_NOT_PERMITTED));
    if rules.unreviewed_above.is_some() {
        instructions.push(give(REFUSE_AS_NOT_EXISTING));
    }
    Some(instructions)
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

    fn verdict(program: &[Instruction], architecture: u32, number: u32, request: u32) -> u32 {
        verdict_with(program, architecture, number, 0, request)
    }

    fn verdict_with(
        program: &[Instruction],
        architecture: u32,
        number: u32,
        first_argument: u32,
        second_argument: u32,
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
                        FIRST_ARGUMENT_LOW_WORD_OFFSET => first_argument,
                        SECOND_ARGUMENT_LOW_WORD_OFFSET => second_argument,
                        other => panic!("loads an unexpected offset {other}"),
                    }
                }
                JUMP_IF_EQUAL | JUMP_IF_AT_LEAST | JUMP_IF_GREATER => {
                    let holds = match instruction.code {
                        JUMP_IF_EQUAL => accumulator == instruction.operand,
                        JUMP_IF_AT_LEAST => accumulator >= instruction.operand,
                        _ => accumulator > instruction.operand,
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

    const IOCTL: u32 = 16;
    const RESOURCE_LIMITS: u32 = 302;

    fn confining(refused: &[u32]) -> Rules<'_> {
        Rules {
            refused,
            unreviewed_above: Some(469),
            refused_requests: Some((IOCTL, &REFUSED_IOCTL_REQUESTS)),
            only_on_the_calling_process: Some(RESOURCE_LIMITS),
        }
    }

    fn listing_only(refused: &[u32]) -> Rules<'_> {
        Rules {
            refused,
            unreviewed_above: None,
            refused_requests: None,
            only_on_the_calling_process: None,
        }
    }

    #[test]
    fn the_filter_refuses_each_listed_call_and_allows_every_other() {
        for architecture in [X86_64, AARCH64] {
            for rules in [
                confining(&[41, 59, 322, 452]),
                listing_only(&[41, 59, 322, 452]),
            ] {
                let program = filtering(architecture, rules).unwrap();
                for refused in [41, 59, 322, 452] {
                    assert_eq!(
                        verdict(&program, architecture.audit_code, refused, 0),
                        REFUSE_AS_NOT_PERMITTED
                    );
                }
                for allowed in [0, 1, 40, 42, 60, 321, 323, 451, 453] {
                    assert_eq!(
                        verdict(&program, architecture.audit_code, allowed, 0),
                        ALLOW
                    );
                }
            }
        }
    }

    #[test]
    fn a_call_above_the_highest_reviewed_is_refused_as_not_existing() {
        for architecture in [X86_64, AARCH64] {
            let program = filtering(architecture, confining(&[41])).unwrap();
            assert_eq!(verdict(&program, architecture.audit_code, 469, 0), ALLOW);
            for unreviewed in [470, 471, 600, 0x3fff_ffff] {
                assert_eq!(
                    verdict(&program, architecture.audit_code, unreviewed, 0),
                    REFUSE_AS_NOT_EXISTING
                );
            }
            let listing = filtering(architecture, listing_only(&[41])).unwrap();
            assert_eq!(verdict(&listing, architecture.audit_code, 470, 0), ALLOW);
        }
    }

    #[test]
    fn the_filter_refuses_only_the_listed_requests_of_ioctl() {
        let program = filtering(X86_64, confining(&[41])).unwrap();
        for request in REFUSED_IOCTL_REQUESTS {
            assert_eq!(
                verdict(&program, X86_64.audit_code, IOCTL, request),
                REFUSE_AS_NOT_PERMITTED
            );
        }
        assert_eq!(verdict(&program, X86_64.audit_code, IOCTL, 0x5401), ALLOW);
    }

    #[test]
    fn the_filter_ends_a_process_calling_as_another_architecture() {
        let program = filtering(X86_64, confining(&[41])).unwrap();
        assert_eq!(
            verdict(&program, AARCH64.audit_code, 0, 0),
            KILL_THE_PROCESS
        );
    }

    #[test]
    fn the_filter_refuses_the_numbers_of_a_foreign_calling_convention() {
        let program = filtering(X86_64, confining(&[41])).unwrap();
        assert_eq!(
            verdict(&program, X86_64.audit_code, 0x4000_0000 + 41, 0),
            REFUSE_AS_NOT_PERMITTED
        );
        assert_eq!(
            verdict(&program, X86_64.audit_code, 0x4000_0000, 0),
            REFUSE_AS_NOT_PERMITTED
        );
    }

    #[test]
    fn a_filter_whose_jumps_would_not_fit_is_not_built() {
        let too_many: Vec<u32> = (0..300).collect();
        assert!(filtering(X86_64, listing_only(&too_many)).is_none());
    }

    #[test]
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    fn this_machine_s_confinement_refuses_the_newer_metadata_calls_and_every_unreviewed_one() {
        let architecture = THIS_ARCHITECTURE.unwrap();
        let ioctl = u32::try_from(libc::SYS_ioctl).unwrap();
        let program: Vec<Instruction> = SystemCallFilter::for_this_machine()
            .unwrap()
            .instructions
            .iter()
            .map(|installed| Instruction {
                code: installed.code,
                jump_if_true: installed.jt,
                jump_if_false: installed.jf,
                operand: installed.k,
            })
            .collect();
        for newer in [452, 463, 466, 469] {
            assert_eq!(
                verdict(&program, architecture.audit_code, newer, 0),
                REFUSE_AS_NOT_PERMITTED,
                "{newer}"
            );
        }
        assert_eq!(
            verdict(&program, architecture.audit_code, 470, 0),
            REFUSE_AS_NOT_EXISTING
        );
        for request in REFUSED_IOCTL_REQUESTS {
            assert_eq!(
                verdict(&program, architecture.audit_code, ioctl, request),
                REFUSE_AS_NOT_PERMITTED,
                "{request:#x}"
            );
        }
        assert_eq!(
            verdict(&program, architecture.audit_code, ioctl, 0x5401),
            ALLOW
        );
        let resource_limits = u32::try_from(libc::SYS_prlimit64).unwrap();
        assert_eq!(
            verdict_with(&program, architecture.audit_code, resource_limits, 0, 9),
            ALLOW
        );
        for another_process in [1, 4242, u32::MAX] {
            assert_eq!(
                verdict_with(
                    &program,
                    architecture.audit_code,
                    resource_limits,
                    another_process,
                    9
                ),
                REFUSE_AS_NOT_PERMITTED,
                "{another_process}"
            );
        }
    }

    #[test]
    fn this_machine_has_a_filter() {
        assert!(SystemCallFilter::for_this_machine().is_some());
        assert!(SystemCallFilter::keeping_every_process_in_its_group().is_some());
    }
}

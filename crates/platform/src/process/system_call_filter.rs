use std::io;

const LOAD_WORD_AT: u16 = 0x20;
const JUMP_IF_EQUAL: u16 = 0x15;
const JUMP_IF_AT_LEAST: u16 = 0x35;
const RETURN: u16 = 0x06;

const INSTRUCTIONS_BEFORE_THE_CHECKS: usize = 4;
const SYSTEM_CALL_NUMBER_OFFSET: u32 = 0;
const ARCHITECTURE_OFFSET: u32 = 4;

const SET_MODE_FILTER: libc::c_uint = 1;
const FILTER_FLAG_SYNCHRONISE_THREADS: libc::c_ulong = 1;

const KILL_THE_PROCESS: u32 = 0x8000_0000;
const ALLOW: u32 = 0x7fff_0000;
const REFUSE_AS_NOT_PERMITTED: u32 = 0x0005_0000 | 1;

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
const REFUSED_SYSTEM_CALLS: [libc::c_long; 25] = [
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
    libc::SYS_chmod,
    libc::SYS_chown,
    libc::SYS_lchown,
    libc::SYS_utime,
    libc::SYS_utimes,
    libc::SYS_futimesat,
];
#[cfg(target_arch = "aarch64")]
const REFUSED_SYSTEM_CALLS: [libc::c_long; 19] = [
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

pub(super) struct SystemCallFilter {
    instructions: Vec<libc::sock_filter>,
}

impl SystemCallFilter {
    pub(super) fn for_this_machine() -> Option<Self> {
        Self::refusing_on_this_machine(&REFUSED_SYSTEM_CALLS)
    }

    pub(super) fn keeping_every_process_in_its_group() -> Option<Self> {
        Self::refusing_on_this_machine(&LEAVING_THE_PROCESS_GROUP)
    }

    fn refusing_on_this_machine(system_calls: &[libc::c_long]) -> Option<Self> {
        let refused: Vec<u32> = system_calls
            .iter()
            .map(|number| u32::try_from(*number).ok())
            .collect::<Option<_>>()?;
        let instructions = refusing(THIS_ARCHITECTURE?, &refused)?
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

fn refusing(architecture: Architecture, refused: &[u32]) -> Option<Vec<Instruction>> {
    let foreign_checks = usize::from(architecture.first_foreign_number.is_some());
    let allow_at = INSTRUCTIONS_BEFORE_THE_CHECKS
        .checked_add(foreign_checks)?
        .checked_add(refused.len())?;
    let refuse_at = allow_at.checked_add(1)?;
    let jump_to_refuse_from = |index: usize| {
        let next = index.checked_add(1)?;
        u8::try_from(refuse_at.checked_sub(next)?).ok()
    };

    let mut instructions = vec![
        load(ARCHITECTURE_OFFSET),
        jump(JUMP_IF_EQUAL, architecture.audit_code, 1, 0),
        give(KILL_THE_PROCESS),
        load(SYSTEM_CALL_NUMBER_OFFSET),
    ];
    if let Some(first_foreign) = architecture.first_foreign_number {
        let distance = jump_to_refuse_from(instructions.len())?;
        instructions.push(jump(JUMP_IF_AT_LEAST, first_foreign, distance, 0));
    }
    for number in refused {
        let distance = jump_to_refuse_from(instructions.len())?;
        instructions.push(jump(JUMP_IF_EQUAL, *number, distance, 0));
    }
    instructions.push(give(ALLOW));
    instructions.push(give(REFUSE_AS_NOT_PERMITTED));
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

    fn verdict(program: &[Instruction], architecture: u32, number: u32) -> u32 {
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
                        other => panic!("loads an unexpected offset {other}"),
                    }
                }
                JUMP_IF_EQUAL | JUMP_IF_AT_LEAST => {
                    let holds = if instruction.code == JUMP_IF_EQUAL {
                        accumulator == instruction.operand
                    } else {
                        accumulator >= instruction.operand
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

    #[test]
    fn the_filter_refuses_each_listed_call_and_allows_every_other() {
        for architecture in [X86_64, AARCH64] {
            let program = refusing(architecture, &[41, 59, 322]).unwrap();
            for refused in [41, 59, 322] {
                assert_eq!(
                    verdict(&program, architecture.audit_code, refused),
                    REFUSE_AS_NOT_PERMITTED
                );
            }
            for allowed in [0, 1, 40, 42, 60, 321, 323] {
                assert_eq!(verdict(&program, architecture.audit_code, allowed), ALLOW);
            }
        }
    }

    #[test]
    fn the_filter_ends_a_process_calling_as_another_architecture() {
        let program = refusing(X86_64, &[41]).unwrap();
        assert_eq!(verdict(&program, AARCH64.audit_code, 0), KILL_THE_PROCESS);
    }

    #[test]
    fn the_filter_refuses_the_numbers_of_a_foreign_calling_convention() {
        let program = refusing(X86_64, &[41]).unwrap();
        assert_eq!(
            verdict(&program, X86_64.audit_code, 0x4000_0000 + 41),
            REFUSE_AS_NOT_PERMITTED
        );
        assert_eq!(
            verdict(&program, X86_64.audit_code, 0x4000_0000),
            REFUSE_AS_NOT_PERMITTED
        );
    }

    #[test]
    fn a_filter_whose_jumps_would_not_fit_is_not_built() {
        let too_many: Vec<u32> = (0..300).collect();
        assert!(refusing(X86_64, &too_many).is_none());
    }

    #[test]
    fn this_machine_has_a_filter() {
        assert!(SystemCallFilter::for_this_machine().is_some());
        assert!(SystemCallFilter::keeping_every_process_in_its_group().is_some());
    }
}

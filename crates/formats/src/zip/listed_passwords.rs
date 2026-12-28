mod content_given;
mod encrypted_data;
mod members_opened;
mod plain_form;
mod readings;

use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::rc::Rc;

use debar_image::{ArchivePasswords, ZipCipher};
use debar_matching::WorkMeter;
use debar_platform::input::InputError;

use crate::accounts::Settlement;
use crate::context::ModuleContext;
use crate::module::{ModuleError, ModuleOutput, PartSource};
use crate::object::Object;
use crate::zip::listed_passwords::encrypted_data::{EncryptionHeader, HeaderEnd, ends_with_each};
use crate::zip::listed_passwords::members_opened::MembersOpened;
use crate::zip::members::Members;
use crate::zip::members_left_out::ENCRYPTED_MEMBER;

const MOST_BYTES_OF_TRIALS_KEPT: usize = 1024 * 1024;

#[derive(Clone, Copy)]
pub enum ListedPasswords<'s> {
    TriedInAFurtherReading(&'s EncryptedArchives),
    TriedInThisReading(&'s PasswordsTried<'s>),
}

#[derive(Default)]
pub struct EncryptedArchives {
    met: Cell<u64>,
    opened: Cell<u64>,
}

impl EncryptedArchives {
    #[must_use]
    pub const fn some_were_met(&self) -> bool {
        self.met.get() > 0
    }

    #[must_use]
    pub const fn each_was_opened(&self) -> bool {
        self.met.get() == self.opened.get()
    }

    fn one_more_met(&self) {
        self.met.set(self.met.get().saturating_add(1));
    }

    fn one_more_opened(&self) {
        self.opened.set(self.opened.get().saturating_add(1));
    }
}

pub struct PasswordsTried<'s> {
    passwords: ArchivePasswords<'s>,
    archives: EncryptedArchives,
    trials: RefCell<VecDeque<Trial>>,
}

struct Trial {
    header: EncryptionHeader,
    ends: Rc<[HeaderEnd]>,
}

impl<'s> PasswordsTried<'s> {
    #[must_use]
    pub fn each_of(passwords: ArchivePasswords<'s>) -> Self {
        Self {
            passwords,
            archives: EncryptedArchives::default(),
            trials: RefCell::default(),
        }
    }

    #[must_use]
    pub const fn archives(&self) -> &EncryptedArchives {
        &self.archives
    }

    fn cipher(&self, at: usize) -> Option<ZipCipher> {
        self.passwords.ciphers_in_the_order_tried().nth(at)
    }

    fn ends_of(
        &self,
        header: EncryptionHeader,
        work: &WorkMeter,
    ) -> Result<Rc<[HeaderEnd]>, InputError> {
        let mut trials = self.trials.borrow_mut();
        if let Some(tried) = trials.iter().find(|trial| trial.header == header) {
            return Ok(Rc::clone(&tried.ends));
        }
        let ends = ends_with_each(header, &self.passwords, work)?;
        let most = MOST_BYTES_OF_TRIALS_KEPT
            .checked_div(size_of_val(&*ends).max(1))
            .unwrap_or(1)
            .max(1);
        while trials.len() >= most {
            trials.pop_front();
        }
        trials.push_back(Trial {
            header,
            ends: Rc::clone(&ends),
        });
        Ok(ends)
    }
}

pub fn members_opened_with<'o>(
    object: Object<'o>,
    context: &ModuleContext,
    listed: ListedPasswords<'_>,
) -> Box<dyn PartSource<'o> + 'o> {
    let members = Members::new(object.clone(), context);
    match listed {
        ListedPasswords::TriedInAFurtherReading(_) => Box::new(NotingEncryptedMembers {
            members,
            some_were_met: false,
        }),
        ListedPasswords::TriedInThisReading(_) => Box::new(WithTheirPasswords {
            object,
            members,
            some_were_met: false,
            is_named: false,
            phase: Phase::ReadingItsMembers,
        }),
    }
}

fn tells_of_an_encrypted_member(output: &ModuleOutput<'_>, context: &ModuleContext) -> bool {
    match output {
        ModuleOutput::Entry(entry) => {
            entry.encrypted && !context.records_wanted() && !context.facts_wanted()
        }
        output => names_an_encrypted_member(output),
    }
}

fn names_an_encrypted_member(output: &ModuleOutput<'_>) -> bool {
    match output {
        ModuleOutput::Fact(fact)
        | ModuleOutput::Settling {
            settlement: Settlement::Fact(fact),
            ..
        } => *fact == ENCRYPTED_MEMBER,
        _ => false,
    }
}

struct NotingEncryptedMembers<'o> {
    members: Members<'o>,
    some_were_met: bool,
}

impl<'o> PartSource<'o> for NotingEncryptedMembers<'o> {
    fn next(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        let output = self.members.next(context)?;
        if !self.some_were_met
            && output
                .as_ref()
                .is_some_and(|output| tells_of_an_encrypted_member(output, context))
            && let Some(ListedPasswords::TriedInAFurtherReading(archives)) =
                context.listed_passwords()
        {
            self.some_were_met = true;
            archives.one_more_met();
        }
        Ok(output)
    }
}

struct WithTheirPasswords<'o> {
    object: Object<'o>,
    members: Members<'o>,
    some_were_met: bool,
    is_named: bool,
    phase: Phase<'o>,
}

enum Phase<'o> {
    ReadingItsMembers,
    Opening(Box<MembersOpened<'o>>),
    Failing(ModuleError),
    Finished,
}

impl<'o> PartSource<'o> for WithTheirPasswords<'o> {
    fn next(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        let Some(ListedPasswords::TriedInThisReading(tried)) = context.listed_passwords() else {
            return self.members.next(context);
        };
        loop {
            match std::mem::replace(&mut self.phase, Phase::Finished) {
                Phase::ReadingItsMembers => match self.members.next(context) {
                    Ok(Some(output)) => {
                        self.phase = Phase::ReadingItsMembers;
                        if !self.some_were_met && tells_of_an_encrypted_member(&output, context) {
                            self.some_were_met = true;
                            tried.archives.one_more_met();
                        }
                        if !names_an_encrypted_member(&output) {
                            return Ok(Some(output));
                        }
                        self.is_named = true;
                        if let ModuleOutput::Settling { owed, .. } = output {
                            owed.settled_by_the_scan();
                        }
                    }
                    Ok(None) if self.some_were_met => {
                        self.phase = Phase::Opening(Box::new(MembersOpened::of(
                            self.object.clone(),
                            context,
                        )));
                    }
                    Ok(None) => return Ok(None),
                    Err(error) => self.phase = Phase::Failing(error),
                },
                Phase::Opening(mut opening) => match opening.next(tried, context) {
                    Ok(Some(part)) => {
                        self.phase = Phase::Opening(opening);
                        return Ok(Some(ModuleOutput::OpenedByAPassword(part)));
                    }
                    Ok(None) => match opening.opened_every_one_of_a_plain_archive(context) {
                        Ok(true) => {
                            tried.archives.one_more_opened();
                            return Ok(None);
                        }
                        Ok(false) => return Ok(self.name_owed()),
                        Err(error) => self.phase = Phase::Failing(error.into()),
                    },
                    Err(error) => self.phase = Phase::Failing(error),
                },
                Phase::Failing(error) => {
                    if let Some(name) = self.name_owed() {
                        self.phase = Phase::Failing(error);
                        return Ok(Some(name));
                    }
                    return Err(error);
                }
                Phase::Finished => return Ok(None),
            }
        }
    }
}

impl<'o> WithTheirPasswords<'o> {
    fn name_owed(&mut self) -> Option<ModuleOutput<'o>> {
        std::mem::take(&mut self.is_named).then_some(ModuleOutput::Fact(ENCRYPTED_MEMBER))
    }
}

use crate::lzfse::Stop;
use crate::lzfse::feed::Feed;
use crate::lzfse::output::Output;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Match {
    pub length: usize,
    pub distance: usize,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Command {
    pub literals: usize,
    pub matched: Option<Match>,
}

pub trait Commands {
    fn next(&mut self, feed: &mut Feed<'_>) -> Result<Option<Command>, Stop>;

    fn literals(&mut self, feed: &mut Feed<'_>, into: &mut [u8]) -> Result<usize, Stop>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Progress {
    RoomNeeded,
    BlockEnded,
}

pub struct Block<C> {
    commands: C,
    pending: Command,
    declared_left: Option<usize>,
    past_the_declared: bool,
}

impl<C: Commands> Block<C> {
    pub fn declaring(raw_bytes: u32, commands: C) -> Self {
        Self {
            declared_left: Some(usize::try_from(raw_bytes).unwrap_or(usize::MAX)),
            ..Self::declaring_nothing(commands)
        }
    }

    pub fn declaring_nothing(commands: C) -> Self {
        Self {
            commands,
            pending: Command::default(),
            declared_left: None,
            past_the_declared: false,
        }
    }

    pub fn into_commands(self) -> C {
        self.commands
    }

    pub fn write(
        &mut self,
        feed: &mut Feed<'_>,
        output: &mut Output<'_, '_>,
    ) -> Result<Progress, Stop> {
        loop {
            if let Progress::RoomNeeded = self.write_pending(feed, output)? {
                return Ok(Progress::RoomNeeded);
            }
            if self.past_the_declared {
                return Err(Stop::Failed);
            }
            feed.pay_for_a_command()?;
            let Some(command) = self.commands.next(feed)? else {
                return match self.declared_left {
                    None | Some(0) => Ok(Progress::BlockEnded),
                    Some(_) => Err(Stop::Failed),
                };
            };
            self.pending = self.within_the_declared(command);
        }
    }

    fn within_the_declared(&mut self, command: Command) -> Command {
        let Some(left) = &mut self.declared_left else {
            return command;
        };
        let literals = command.literals.min(*left);
        *left = left.saturating_sub(literals);
        let matched = command.matched.map(|matched| Match {
            length: matched.length.min(*left),
            ..matched
        });
        *left = left.saturating_sub(matched.map_or(0, |matched| matched.length));
        let cut = Command { literals, matched };
        self.past_the_declared = cut != command;
        cut
    }

    fn write_pending(
        &mut self,
        feed: &mut Feed<'_>,
        output: &mut Output<'_, '_>,
    ) -> Result<Progress, Stop> {
        while self.pending.literals > 0 {
            let count = self.pending.literals.min(output.room_left());
            if count == 0 {
                return Ok(Progress::RoomNeeded);
            }
            feed.pay_for_output(count)?;
            let room = output.room().get_mut(..count).unwrap_or_default();
            let written = self.commands.literals(feed, room)?;
            output.wrote(written);
            self.pending.literals = self.pending.literals.saturating_sub(written);
        }
        if let Some(matched) = &mut self.pending.matched {
            if !output.reaches(matched.distance) {
                return Err(Stop::Failed);
            }
            let count = matched.length.min(output.room_left());
            feed.pay_for_output(count)?;
            output.repeat(matched.distance, count);
            matched.length = matched.length.saturating_sub(count);
            if matched.length > 0 {
                return Ok(Progress::RoomNeeded);
            }
            self.pending.matched = None;
        }
        Ok(Progress::BlockEnded)
    }
}

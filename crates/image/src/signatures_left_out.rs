use std::fmt;

use crate::record_codec::{RecordFields, RecordMalformed, RecordTooLarge, RecordWriter, Records};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeftOutBecause {
    NotSupported,
    SwitchedOff,
    Damaged,
}

const NOT_SUPPORTED: u8 = 0;
const SWITCHED_OFF: u8 = 1;
const DAMAGED: u8 = 2;

impl LeftOutBecause {
    const fn recorded(self) -> u8 {
        match self {
            Self::NotSupported => NOT_SUPPORTED,
            Self::SwitchedOff => SWITCHED_OFF,
            Self::Damaged => DAMAGED,
        }
    }

    const fn read(recorded: u8) -> Result<Self, RecordMalformed> {
        match recorded {
            NOT_SUPPORTED => Ok(Self::NotSupported),
            SWITCHED_OFF => Ok(Self::SwitchedOff),
            DAMAGED => Ok(Self::Damaged),
            _ => Err(RecordMalformed),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignaturesLeftOut {
    pub file: String,
    pub member: Option<String>,
    pub holds: String,
    pub lines: u64,
    pub signed_by_the_publisher: bool,
    pub because: LeftOutBecause,
}

impl fmt::Display for SignaturesLeftOut {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(member) = &self.member {
            write!(formatter, "{member} in ")?;
        }
        let lines = if self.lines == 1 { "line" } else { "lines" };
        write!(
            formatter,
            "{} ({}, {} {lines}{})",
            self.file,
            self.holds,
            self.lines,
            match self.because {
                LeftOutBecause::NotSupported => "",
                LeftOutBecause::SwitchedOff => ", switched off by the databases",
                LeftOutBecause::Damaged => ", not read past the damage",
            }
        )
    }
}

pub fn first_and_how_many_more<Named: fmt::Display>(named: &[Named], most: usize) -> String {
    let first: Vec<String> = named.iter().take(most).map(Named::to_string).collect();
    match named.len().saturating_sub(first.len()) {
        0 => first.join(", "),
        more => format!("{} and {more} more", first.join(", ")),
    }
}

pub(crate) fn build(left_out: &[SignaturesLeftOut]) -> Result<Vec<u8>, RecordTooLarge> {
    let mut records = RecordWriter::default();
    for file in left_out {
        let mut fields = RecordFields::default();
        fields
            .bytes(file.file.as_bytes())?
            .flag(file.member.is_some())
            .bytes(file.member.as_deref().unwrap_or_default().as_bytes())?
            .bytes(file.holds.as_bytes())?
            .u64(file.lines)
            .flag(file.signed_by_the_publisher)
            .byte(file.because.recorded());
        records.record(&fields)?;
    }
    Ok(records.finish())
}

pub(crate) fn read(bytes: &[u8]) -> Result<Vec<SignaturesLeftOut>, RecordMalformed> {
    let left_out = Records::read(bytes)?.all(|fields| {
        let file = fields.text()?.to_owned();
        let in_a_member = fields.flag()?;
        let member = fields.text()?;
        Ok(SignaturesLeftOut {
            file,
            member: in_a_member.then(|| member.to_owned()),
            holds: fields.text()?.to_owned(),
            lines: fields.u64()?,
            signed_by_the_publisher: fields.flag()?,
            because: LeftOutBecause::read(fields.byte()?)?,
        })
    })?;
    if left_out.is_empty() {
        Err(RecordMalformed)
    } else {
        Ok(left_out)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]

    use super::*;

    fn left_out() -> Vec<SignaturesLeftOut> {
        vec![
            SignaturesLeftOut {
                file: "own.yara".to_owned(),
                member: None,
                holds: "YARA rules".to_owned(),
                lines: 1,
                signed_by_the_publisher: false,
                because: LeftOutBecause::NotSupported,
            },
            SignaturesLeftOut {
                file: "daily.cvd".to_owned(),
                member: Some("daily.ldb".to_owned()),
                holds: "logical signatures".to_owned(),
                lines: 7,
                signed_by_the_publisher: true,
                because: LeftOutBecause::SwitchedOff,
            },
            SignaturesLeftOut {
                file: "own.ioc".to_owned(),
                member: None,
                holds: "indicators of compromise".to_owned(),
                lines: 3,
                signed_by_the_publisher: false,
                because: LeftOutBecause::Damaged,
            },
        ]
    }

    #[test]
    fn what_was_left_out_reads_back_as_it_was_recorded() {
        assert_eq!(read(&build(&left_out()).unwrap()).unwrap(), left_out());
    }

    #[test]
    fn a_count_that_disagrees_with_the_records_is_refused_and_never_read_as_fewer_files() {
        let recorded = build(&left_out()).unwrap();
        for count in [0_u32, 2, 4, u32::MAX] {
            let mut changed = recorded.clone();
            changed[..4].copy_from_slice(&count.to_le_bytes());
            assert_eq!(read(&changed), Err(RecordMalformed), "{count}");
        }
        assert_eq!(read(&[0; 4]), Err(RecordMalformed));
        assert_eq!(read(&[recorded, vec![0]].concat()), Err(RecordMalformed));
    }

    #[test]
    fn a_long_list_names_the_first_and_counts_the_rest() {
        let files: Vec<String> = (0..12).map(|file| format!("{file}.yara")).collect();

        assert!(first_and_how_many_more(&files, 10).ends_with(", 9.yara and 2 more"));
        assert_eq!(first_and_how_many_more(&files[..2], 10), "0.yara, 1.yara");
        assert_eq!(
            first_and_how_many_more(&left_out(), 3),
            "own.yara (YARA rules, 1 line), daily.ldb in daily.cvd (logical signatures, 7 lines, switched off by the databases), own.ioc (indicators of compromise, 3 lines, not read past the damage)"
        );
    }
}

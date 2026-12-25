use std::fmt;

use crate::engine_features::EngineFeature;
use crate::record_codec::{RecordFields, RecordMalformed, RecordTooLarge, RecordWriter, Records};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WhenSwitchedOff {
    ScansLess,
    MatchesDifferently,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SwitchedOffByALine {
    pub feature: EngineFeature,
    pub debar: WhenSwitchedOff,
    pub file: String,
    pub member: Option<String>,
    pub line: u64,
}

impl fmt::Display for SwitchedOffByALine {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(member) = &self.member {
            write!(formatter, "{member} in ")?;
        }
        write!(
            formatter,
            "{} line {} turns off {}, so Debar {}",
            self.file,
            self.line,
            self.feature.name(),
            match self.debar {
                WhenSwitchedOff::ScansLess => "scans less",
                WhenSwitchedOff::MatchesDifferently => "matches differently",
            }
        )
    }
}

pub(crate) fn build(switched_off: &[SwitchedOffByALine]) -> Result<Vec<u8>, RecordTooLarge> {
    let mut records = RecordWriter::default();
    for switched in switched_off {
        let mut fields = RecordFields::default();
        fields
            .u64(u64::from(switched.feature.code()))
            .flag(switched.debar == WhenSwitchedOff::ScansLess)
            .bytes(switched.file.as_bytes())?
            .flag(switched.member.is_some())
            .bytes(switched.member.as_deref().unwrap_or_default().as_bytes())?
            .u64(switched.line);
        records.record(&fields)?;
    }
    Ok(records.finish())
}

pub(crate) fn read(bytes: &[u8]) -> Result<Vec<SwitchedOffByALine>, RecordMalformed> {
    let switched_off = Records::read(bytes)?.all(|fields| {
        let feature = u16::try_from(fields.u64()?)
            .ok()
            .and_then(EngineFeature::of_code)
            .ok_or(RecordMalformed)?;
        let scans_less = fields.flag()?;
        let file = fields.text()?.to_owned();
        let in_a_member = fields.flag()?;
        let member = fields.text()?;
        Ok(SwitchedOffByALine {
            feature,
            debar: if scans_less {
                WhenSwitchedOff::ScansLess
            } else {
                WhenSwitchedOff::MatchesDifferently
            },
            file,
            member: in_a_member.then(|| member.to_owned()),
            line: fields.u64()?,
        })
    })?;
    if switched_off.is_empty() {
        Err(RecordMalformed)
    } else {
        Ok(switched_off)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn what_was_switched_off_reads_back_as_it_was_recorded_and_names_its_line() {
        let switched_off = vec![
            SwitchedOffByALine {
                feature: EngineFeature::ArchiveRar,
                debar: WhenSwitchedOff::ScansLess,
                file: "own.cfg".to_owned(),
                member: None,
                line: 3,
            },
            SwitchedOffByALine {
                feature: EngineFeature::RegularExpressionOptions,
                debar: WhenSwitchedOff::MatchesDifferently,
                file: "daily.cvd".to_owned(),
                member: Some("daily.cfg".to_owned()),
                line: 1,
            },
        ];

        assert_eq!(read(&build(&switched_off).unwrap()).unwrap(), switched_off);
        assert_eq!(
            switched_off
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            [
                "own.cfg line 3 turns off archive-rar, so Debar scans less",
                "daily.cfg in daily.cvd line 1 turns off regular-expression-options, so Debar matches differently",
            ]
        );
    }

    #[test]
    fn a_damaged_record_of_what_was_switched_off_is_refused() {
        assert!(read(&[]).is_err());
        assert!(read(&[1]).is_err());
    }
}

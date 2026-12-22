use crate::record_codec::{RecordFields, RecordMalformed, RecordTooLarge, RecordWriter, Records};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignaturesLeftOut {
    pub file: String,
    pub member: Option<String>,
    pub holds: String,
    pub lines: u64,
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
            .u64(file.lines);
        records.record(&fields)?;
    }
    Ok(records.finish())
}

pub(crate) fn read(bytes: &[u8]) -> Result<Vec<SignaturesLeftOut>, RecordMalformed> {
    Records::read(bytes)?
        .each()
        .map(|record| {
            let mut fields = record?;
            let file = fields.text()?.to_owned();
            let in_a_member = fields.flag()?;
            let member = fields.text()?;
            let left_out = SignaturesLeftOut {
                file,
                member: in_a_member.then(|| member.to_owned()),
                holds: fields.text()?.to_owned(),
                lines: fields.u64()?,
            };
            fields.finish()?;
            Ok(left_out)
        })
        .collect()
}

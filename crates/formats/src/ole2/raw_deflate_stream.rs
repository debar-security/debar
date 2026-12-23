use debar_platform::input::{InputError, ObjectBytes};

use crate::byte_store::Production;
use crate::deflate_decoder::{DeflateDecoder, DeflateStop};
use crate::limits::Extent;
use crate::module::ModuleError;
use crate::object::Object;
use crate::ole2::zlib_stream::{InflatedStream, Inflation};

const BYTES_READ_AT_ONCE: u64 = 8192;
const BYTES_INFLATED_AT_ONCE: usize = 8192;

pub fn inflate(
    compressed: &Object<'_>,
    largest_file: Option<u64>,
    production: &mut dyn Production,
) -> Result<InflatedStream, ModuleError> {
    let mut decoder = DeflateDecoder::raw(compressed.work());
    let mut input = Vec::new();
    let mut used = 0usize;
    let mut read = 0u64;
    let mut inflated = Vec::with_capacity(BYTES_INFLATED_AT_ONCE);
    let mut produced = 0u64;
    let ended = loop {
        if used >= input.len() {
            let take = compressed
                .length()
                .saturating_sub(read)
                .min(BYTES_READ_AT_ONCE);
            if take == 0 {
                break Inflation::InPart;
            }
            input.resize(usize::try_from(take).unwrap_or(0), 0);
            compressed.read_at(read, &mut input)?;
            read = read.saturating_add(take);
            used = 0;
        }
        inflated.clear();
        let decoded = decoder.decode(
            input.get(used..).unwrap_or_default(),
            &mut inflated,
            BYTES_INFLATED_AT_ONCE,
        );
        used = used.saturating_add(decoded.used);
        compressed.charge_decoded(inflated.len())?;
        let inflated_up_to = produced.saturating_add(inflated.as_slice().length());
        if largest_file.is_some_and(|largest| inflated_up_to > largest) {
            return Ok(InflatedStream {
                inflation: Inflation::Whole,
                extent: Extent::Cut {
                    dropped_bytes_end_at: inflated_up_to,
                },
                read: bytes_used(read, &input, used),
            });
        }
        production.write(&inflated)?;
        produced = inflated_up_to;
        match decoded.stop {
            DeflateStop::OutputFull | DeflateStop::InputShort => {}
            DeflateStop::StreamEnd => break Inflation::Whole,
            DeflateStop::Corrupt | DeflateStop::NeedsADictionary => break Inflation::InPart,
            DeflateStop::WorkSpent => return Err(ModuleError::Input(InputError::WorkSpent)),
        }
    };
    Ok(InflatedStream {
        inflation: match ended {
            Inflation::InPart if produced == 0 => Inflation::Failed,
            ended => ended,
        },
        extent: Extent::Whole,
        read: bytes_used(read, &input, used),
    })
}

fn bytes_used(read: u64, input: &[u8], used: usize) -> u64 {
    read.saturating_sub(input.get(used..).unwrap_or_default().length())
}

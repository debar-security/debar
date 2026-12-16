use crate::packed_executables::working_image::WorkingImage;
use crate::petite_packed_executables::ImagePosition;
use crate::petite_packed_executables::table::Record;

#[derive(Debug, Clone, Copy)]
pub struct PlacedRecord {
    pub record: Record,
    pub at: u32,
}

pub fn in_address_order(mut records: Vec<Record>) -> Vec<Record> {
    records.sort_by_key(|record| record.address);
    let next_addresses: Vec<u32> = records
        .iter()
        .skip(1)
        .map(|record| record.address)
        .collect();
    for (record, next) in records.iter_mut().zip(next_addresses) {
        record.memory = next.wrapping_sub(record.address);
    }
    records
}

pub fn compacted(
    image: &mut WorkingImage<'_, '_>,
    lowest: u32,
    records: &[Record],
) -> Option<Vec<PlacedRecord>> {
    let mut placed: Vec<PlacedRecord> = Vec::with_capacity(records.len());
    for &record in records {
        let previous_at = placed.last().map_or(0, |previous| previous.at);
        let after_the_previous = placed.last().map_or(0, |previous| {
            previous.at.wrapping_add(previous.record.length)
        });
        let mut place = PlacedRecord {
            record,
            at: after_the_previous,
        };
        if record.length > 0 {
            if let Some(to) = ImagePosition::of(after_the_previous, 0).within(image, record.length)
            {
                let from =
                    ImagePosition::of(record.address, lowest).within(image, record.length)?;
                image.moved(from, to, usize::try_from(record.length).ok()?)?;
            } else {
                place.at = previous_at;
                place.record.length = 0;
            }
        }
        placed.push(place);
    }
    Some(placed)
}

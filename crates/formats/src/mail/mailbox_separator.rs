pub const MAILBOX_SEPARATOR: &[u8] = b"From ";
const WEEKDAYS: [&[u8]; 7] = [b"Mon", b"Tue", b"Wed", b"Thu", b"Fri", b"Sat", b"Sun"];
const MONTHS: [&[u8]; 12] = [
    b"Jan", b"Feb", b"Mar", b"Apr", b"May", b"Jun", b"Jul", b"Aug", b"Sep", b"Oct", b"Nov", b"Dec",
];
const WORDS_OF_A_DATE: usize = 5;
const WORDS_OF_A_ZONE: usize = 1;

pub fn is_dated_as_a_mailbox_separator(line: &[u8]) -> bool {
    let Some(named) = line.strip_prefix(MAILBOX_SEPARATOR) else {
        return false;
    };
    let mut words = named
        .rsplit(|byte| matches!(byte, b' ' | b'\t'))
        .filter(|word| !word.is_empty());
    let mut ends = [b"".as_slice(); WORDS_OF_A_DATE + WORDS_OF_A_ZONE];
    for (slot, word) in ends.iter_mut().zip(&mut words) {
        *slot = word;
    }
    let [last, fifth, fourth, third, second, first] = ends;
    let has_an_address_before_its_zoned_date = words.next().is_some();
    (!first.is_empty() && is_a_date([fifth, fourth, third, second], last))
        || (has_an_address_before_its_zoned_date
            && ((is_a_zone(fifth) && is_a_date([fourth, third, second, first], last))
                || (is_a_zone(last) && is_a_date([fourth, third, second, first], fifth))))
}

fn is_a_date([time, day, month, weekday]: [&[u8]; 4], year: &[u8]) -> bool {
    WEEKDAYS.contains(&weekday)
        && MONTHS.contains(&month)
        && matches!(day.len(), 1 | 2)
        && day.iter().all(u8::is_ascii_digit)
        && year.len() == 4
        && year.iter().all(u8::is_ascii_digit)
        && is_a_time(time)
}

fn is_a_time(time: &[u8]) -> bool {
    let two_digits = |part: &[u8]| part.len() == 2 && part.iter().all(u8::is_ascii_digit);
    let parts = time.split(|byte| *byte == b':');
    matches!(parts.clone().count(), 2 | 3) && parts.into_iter().all(two_digits)
}

fn is_a_zone(word: &[u8]) -> bool {
    match word.split_first() {
        Some((b'+' | b'-', offset)) => offset.len() == 4 && offset.iter().all(u8::is_ascii_digit),
        _ => !word.is_empty() && word.iter().all(u8::is_ascii_uppercase),
    }
}

#[cfg(test)]
mod tests {
    use super::is_dated_as_a_mailbox_separator;

    #[test]
    fn only_a_line_ending_in_a_date_as_a_mailbox_writes_it_is_dated_as_a_separator() {
        for dated in [
            "From a@b.c Sat Jan  3 01:05:34 2026",
            "From a@b.c  Sat Jan 13 01:05 2026 ",
            "From bob at example.org  Sat Jan  3 01:05:34 2026",
            "From 1234@xxx Sat Jan 03 01:05:34 +0000 2026",
            "From - Sat Jan  3 01:05:34 2026",
            "From a@b.c Sat Jan  3 01:05:34 2026 -0700",
            "From a@b.c Sat Jan  3 01:05:34 UTC 2026",
        ] {
            assert!(is_dated_as_a_mailbox_separator(dated.as_bytes()), "{dated}");
        }
        for undated in [
            "From 14 March 2026 at 10:30 we moved.",
            "From a@b.c 2026 10:00",
            "From Bob Smith, 14 March 2026 10:30",
            "From a@b.c Sat Jan 3 2026",
            "From a@b.c Sat Jan  3 1:05:34 2026",
            "From a@b.c Sat Jan  3 01:05:34 2026 and more",
            "From a@b.c Someday Jan  3 01:05:34 2026",
            "From",
            "From ",
            "From Sat Jan  3 01:05:34 2026",
            "From Sat Jan  3 01:05:34 UTC 2026",
            ">From a@b.c Sat Jan  3 01:05:34 2026",
        ] {
            assert!(
                !is_dated_as_a_mailbox_separator(undated.as_bytes()),
                "{undated}"
            );
        }
    }
}

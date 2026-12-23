const SIGNIFICANT_DIGITS: i32 = 6;
const LOWEST_PLAIN_EXPONENT: i32 = -4;
const BYTES_OF_A_LONG_FLOAT: usize = 12;

pub fn integer_value(digits: &[u8]) -> i64 {
    let mut value: i64 = 0;
    for &digit in digits.iter().take_while(|byte| byte.is_ascii_digit()) {
        value = value
            .saturating_mul(10)
            .saturating_add(i64::from(digit.wrapping_sub(b'0')));
    }
    i64::from(lowest_32_bits_as_signed(value))
}

fn lowest_32_bits_as_signed(value: i64) -> i32 {
    let [first, second, third, fourth, ..] = value.to_le_bytes();
    i32::from_le_bytes([first, second, third, fourth])
}

pub fn float_value(text: &[u8]) -> f64 {
    let whole = leading_digits(text);
    let mut rest = text.get(whole.len()..).unwrap_or_default();
    let mut fraction: &[u8] = &[];
    if let Some(after_point) = rest.strip_prefix(b".") {
        fraction = leading_digits(after_point);
        rest = after_point.get(fraction.len()..).unwrap_or_default();
    }
    let mut written = Vec::with_capacity(text.len().saturating_add(4));
    written.extend_from_slice(if whole.is_empty() { b"0" } else { whole });
    written.push(b'.');
    written.extend_from_slice(if fraction.is_empty() { b"0" } else { fraction });
    written.extend_from_slice(exponent_part(rest));
    std::str::from_utf8(&written)
        .ok()
        .and_then(|number| number.parse::<f64>().ok())
        .unwrap_or(0.0)
}

fn leading_digits(text: &[u8]) -> &[u8] {
    let length = text.iter().take_while(|byte| byte.is_ascii_digit()).count();
    text.get(..length).unwrap_or_default()
}

fn exponent_part(text: &[u8]) -> &[u8] {
    let Some(after_e) = text.strip_prefix(b"e").or_else(|| text.strip_prefix(b"E")) else {
        return &[];
    };
    let signed = usize::from(matches!(after_e.first(), Some(b'+' | b'-')));
    let digits = leading_digits(after_e.get(signed..).unwrap_or_default()).len();
    if digits == 0 {
        return &[];
    }
    text.get(..signed.saturating_add(digits).saturating_add(1))
        .unwrap_or_default()
}

pub fn decimal_digits(value: usize) -> usize {
    value
        .checked_ilog10()
        .and_then(|below| usize::try_from(below).ok())
        .map_or(1, |below| below.saturating_add(1))
}

pub fn most_bytes_of_an_integer(value: i64) -> usize {
    const SIGN: usize = 1;
    usize::try_from(value.unsigned_abs())
        .map_or(BYTES_OF_A_LONG_FLOAT, decimal_digits)
        .saturating_add(if value < 0 { SIGN } else { 0 })
}

pub fn most_bytes_of_a_float(value: f64) -> usize {
    const POINT: usize = 1;
    const WHOLE_DIGITS: [f64; 6] = [1e1, 1e2, 1e3, 1e4, 1e5, 1e6];
    const DECIMALS: [f64; 3] = [1.0, 10.0, 100.0];
    let whole = WHOLE_DIGITS.iter().position(|&end| value < end);
    let decimals = DECIMALS
        .iter()
        .position(|scale| (value * scale).fract() == 0.0);
    match (whole, decimals) {
        (Some(whole), Some(decimals)) if value >= 0.0 => whole
            .saturating_add(1)
            .saturating_add(POINT)
            .saturating_add(decimals),
        _ => BYTES_OF_A_LONG_FLOAT,
    }
}

pub fn integer_text(value: i64) -> Vec<u8> {
    value.to_string().into_bytes()
}

pub fn float_text(value: f64) -> Vec<u8> {
    if value.is_infinite() {
        return if value > 0.0 {
            b"inf".to_vec()
        } else {
            b"-inf".to_vec()
        };
    }
    if value.is_nan() {
        return b"nan".to_vec();
    }
    if value == 0.0 {
        return if value.is_sign_negative() {
            b"-0".to_vec()
        } else {
            b"0".to_vec()
        };
    }
    let precision = usize::try_from(SIGNIFICANT_DIGITS.saturating_sub(1)).unwrap_or(0);
    let scientific = format!("{value:.precision$e}");
    let (mantissa, exponent) = scientific.split_once('e').unwrap_or((&scientific, "0"));
    let exponent: i32 = exponent.parse().unwrap_or(0);
    if (LOWEST_PLAIN_EXPONENT..SIGNIFICANT_DIGITS).contains(&exponent) {
        let decimals = usize::try_from(
            SIGNIFICANT_DIGITS
                .saturating_sub(1)
                .saturating_sub(exponent),
        )
        .unwrap_or(0);
        return without_trailing_zeros(&format!("{value:.decimals$}")).into_bytes();
    }
    let sign = if exponent < 0 { '-' } else { '+' };
    let magnitude = exponent.unsigned_abs();
    format!("{}e{sign}{magnitude:02}", without_trailing_zeros(mantissa)).into_bytes()
}

fn without_trailing_zeros(number: &str) -> String {
    if !number.contains('.') {
        return number.to_owned();
    }
    number
        .trim_end_matches('0')
        .trim_end_matches('.')
        .to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn integer(digits: &str) -> String {
        String::from_utf8(integer_text(integer_value(digits.as_bytes()))).unwrap_or_default()
    }

    fn float(text: &str) -> String {
        String::from_utf8(float_text(float_value(text.as_bytes()))).unwrap_or_default()
    }

    #[test]
    fn an_integer_saturates_then_keeps_its_lowest_32_bits_as_a_signed_value() {
        assert_eq!(integer("010"), "10");
        assert_eq!(integer("2147483647"), "2147483647");
        assert_eq!(integer("2147483648"), "-2147483648");
        assert_eq!(integer("4294967296"), "0");
        assert_eq!(integer("99999999999"), "1215752191");
        assert_eq!(integer("9223372036854775808"), "-1");
    }

    #[test]
    fn a_float_takes_its_longest_valid_prefix_and_is_written_with_six_significant_digits() {
        assert_eq!(float("1.5e"), "1.5");
        assert_eq!(float("1.5e+"), "1.5");
        assert_eq!(float("5."), "5");
        assert_eq!(float("1.5e3"), "1500");
        assert_eq!(float("1.5e5e5"), "150000");
        assert_eq!(float("123456.7"), "123457");
        assert_eq!(float("1234567.0"), "1.23457e+06");
        assert_eq!(float("0.00001"), "1e-05");
        assert_eq!(float("1.0e999"), "inf");
        assert_eq!(float("1.0e-310"), "1e-310");
        assert_eq!(float("0.0"), "0");
    }
}

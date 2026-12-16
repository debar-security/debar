#[expect(clippy::as_conversions, clippy::cast_possible_truncation)]
pub(crate) const fn nearest_single(value: f64) -> f32 {
    value as f32
}

#[expect(clippy::as_conversions, clippy::cast_precision_loss)]
pub(crate) const fn single_of_count(count: u32) -> f32 {
    count as f32
}

#[expect(clippy::as_conversions, clippy::cast_possible_truncation)]
pub(crate) const fn truncated_toward_zero(value: f64) -> i32 {
    value as i32
}

#[expect(clippy::as_conversions, clippy::cast_possible_truncation)]
pub(crate) const fn saturated_whole(value: f32) -> i64 {
    value as i64
}

#[expect(
    clippy::as_conversions,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss
)]
pub(crate) const fn saturated_byte(value: f32) -> u8 {
    value as u8
}

#[expect(
    clippy::as_conversions,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss
)]
pub(crate) const fn saturated_wide(value: f32) -> u16 {
    value as u16
}

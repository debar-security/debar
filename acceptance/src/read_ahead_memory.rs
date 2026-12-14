pub const PAGE_BYTES: u64 = 4096;
pub const BOOKKEEPING_BYTES_PER_PAGE: u64 = 256;
pub const DEFAULT_READ_AHEAD_BYTES: u64 = 4 * 1024 * 1024;

#[must_use]
pub const fn pages_and_bookkeeping_kept_open(read_ahead_bytes: u64) -> u64 {
    (read_ahead_bytes / PAGE_BYTES)
        .saturating_mul(PAGE_BYTES.saturating_add(BOOKKEEPING_BYTES_PER_PAGE))
}

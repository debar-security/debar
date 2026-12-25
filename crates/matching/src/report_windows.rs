use debar_image::ReportWindows;

pub(crate) fn combined_report_windows(
    each_group: impl Iterator<Item = ReportWindows>,
) -> Option<ReportWindows> {
    each_group.reduce(|combined, windows| ReportWindows {
        length: combined.length.max(windows.length),
        overlap: combined.overlap.max(windows.overlap),
    })
}

fn step(windows: ReportWindows) -> u64 {
    u64::from(windows.length.saturating_sub(windows.overlap)).max(1)
}

pub(crate) fn report_window(windows: Option<ReportWindows>, match_end: u64) -> u64 {
    windows.map_or(0, |windows| {
        match_end
            .saturating_sub(u64::from(windows.length))
            .div_ceil(step(windows))
    })
}

pub(crate) fn window_start(windows: Option<ReportWindows>, window: u64) -> u64 {
    windows.map_or(0, |windows| window.saturating_mul(step(windows)))
}

pub(crate) fn window_end(windows: Option<ReportWindows>, window: u64) -> u64 {
    windows.map_or(u64::MAX, |held| {
        window_start(windows, window).saturating_add(u64::from(held.length))
    })
}

pub(crate) fn next_window_exists(
    windows: Option<ReportWindows>,
    window: u64,
    object_length: u64,
) -> bool {
    window_end(windows, window) <= object_length
}

// SPDX-License-Identifier: AGPL-3.0-only

//! Lightweight terminal table and semantic styling helpers for CLI views.
//!
//! Respects `NO_COLOR` and stdout TTY detection so piped output and CI logs stay
//! plain, aligned ASCII without ANSI escapes.

use std::io::IsTerminal as _;

/// Whether stdout supports ANSI color sequences.
#[must_use]
pub fn color_enabled() -> bool {
    std::io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none()
}

/// Semantic terminal styling that collapses to plain text when color is disabled.
#[derive(Debug, Clone, Copy)]
pub struct Style {
    color: bool,
}

impl Style {
    #[must_use]
    pub fn detect() -> Self {
        Self {
            color: color_enabled(),
        }
    }

    #[cfg(test)]
    #[must_use]
    pub const fn plain() -> Self {
        Self { color: false }
    }

    fn paint(self, code: &str, text: &str) -> String {
        if self.color {
            format!("\x1b[{code}m{text}\x1b[0m")
        } else {
            text.to_owned()
        }
    }

    #[must_use]
    pub fn bold(self, text: &str) -> String {
        self.paint("1", text)
    }

    #[must_use]
    pub fn dim(self, text: &str) -> String {
        self.paint("2", text)
    }

    #[must_use]
    pub fn green(self, text: &str) -> String {
        self.paint("32", text)
    }

    #[must_use]
    pub fn red(self, text: &str) -> String {
        self.paint("31", text)
    }

    #[must_use]
    pub fn yellow(self, text: &str) -> String {
        self.paint("33", text)
    }

    #[must_use]
    pub fn cyan(self, text: &str) -> String {
        self.paint("36", text)
    }

    #[must_use]
    pub fn bold_cyan(self, text: &str) -> String {
        self.paint("1;36", text)
    }
}

/// Column alignment in a [`Table`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Align {
    Left,
    Right,
}

/// A simple, Unicode-width-aware terminal table.
#[derive(Debug, Clone)]
pub struct Table {
    headers: Vec<String>,
    aligns: Vec<Align>,
    rows: Vec<Vec<String>>,
    indent: usize,
}

impl Table {
    #[must_use]
    pub fn new(headers: impl IntoIterator<Item = impl Into<String>>) -> Self {
        let headers: Vec<String> = headers.into_iter().map(Into::into).collect();
        let aligns = vec![Align::Left; headers.len()];
        Self {
            headers,
            aligns,
            rows: Vec::new(),
            indent: 0,
        }
    }

    #[must_use]
    pub fn with_align(mut self, aligns: impl IntoIterator<Item = Align>) -> Self {
        for (slot, align) in self.aligns.iter_mut().zip(aligns) {
            *slot = align;
        }
        self
    }

    #[must_use]
    pub const fn with_indent(mut self, indent: usize) -> Self {
        self.indent = indent;
        self
    }

    pub fn push_row(&mut self, row: impl IntoIterator<Item = impl Into<String>>) {
        self.rows.push(row.into_iter().map(Into::into).collect());
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    /// Renders the table to a multi-line string.
    #[must_use]
    pub fn render(&self, style: Style) -> String {
        let cols = self.headers.len();
        if cols == 0 {
            return String::new();
        }
        let mut widths: Vec<usize> = self.headers.iter().map(|h| display_width(h)).collect();
        for row in &self.rows {
            for (idx, cell) in row.iter().take(cols).enumerate() {
                widths[idx] = widths[idx].max(display_width(cell));
            }
        }

        let mut out = String::new();
        let pad = " ".repeat(self.indent);

        // Header line
        out.push_str(&pad);
        for (idx, header) in self.headers.iter().enumerate() {
            let align = self.aligns[idx];
            let formatted = pad_cell(header, widths[idx], align, idx + 1 == cols);
            out.push_str(&style.bold(&formatted));
            if idx + 1 < cols {
                out.push_str("  ");
            }
        }
        out.push('\n');

        // Separator line
        out.push_str(&pad);
        let sep: String = widths
            .iter()
            .map(|w| "─".repeat(*w))
            .collect::<Vec<_>>()
            .join("  ");
        out.push_str(&style.dim(&sep));
        out.push('\n');

        // Data rows
        for row in &self.rows {
            out.push_str(&pad);
            for idx in 0..cols {
                let cell = row.get(idx).map(String::as_str).unwrap_or("");
                let align = self.aligns[idx];
                out.push_str(&pad_cell(cell, widths[idx], align, idx + 1 == cols));
                if idx + 1 < cols {
                    out.push_str("  ");
                }
            }
            out.push('\n');
        }
        out
    }
}

fn pad_cell(text: &str, width: usize, align: Align, is_last: bool) -> String {
    let vis = display_width(text);
    if vis >= width {
        return text.to_owned();
    }
    let gap = width - vis;
    match align {
        Align::Left => {
            if is_last {
                text.to_owned()
            } else {
                format!("{text}{}", " ".repeat(gap))
            }
        }
        Align::Right => format!("{}{text}", " ".repeat(gap)),
    }
}

/// Computes terminal cell width of `text`, ignoring ANSI CSI escape sequences.
#[must_use]
pub fn display_width(text: &str) -> usize {
    let mut width = 0usize;
    let mut chars = text.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' && chars.peek() == Some(&'[') {
            chars.next();
            for next in chars.by_ref() {
                if ('@'..='~').contains(&next) {
                    break;
                }
            }
            continue;
        }
        width += char_width(ch);
    }
    width
}

/// Approximate terminal cell width of a Unicode scalar value.
fn char_width(ch: char) -> usize {
    let cp = ch as u32;
    if ch.is_control() || matches!(cp, 0x0300..=0x036F | 0x200B..=0x200F | 0xFE00..=0xFE0F) {
        return 0;
    }
    // CJK Unified Ideographs, Fullwidth Forms, Hangul, Kana, and common Emoji blocks.
    if matches!(
        cp,
        0x1100..=0x115F
            | 0x2E80..=0x303E
            | 0x3040..=0xA4CF
            | 0xAC00..=0xD7A3
            | 0xF900..=0xFAFF
            | 0xFE10..=0xFE19
            | 0xFE30..=0xFE6F
            | 0xFF00..=0xFF60
            | 0xFFE0..=0xFFE6
            | 0x1F300..=0x1F9FF
            | 0x1FA70..=0x1FAFF
            | 0x20000..=0x2FFFD
            | 0x30000..=0x3FFFD
    ) {
        2
    } else {
        1
    }
}

/// Formats a byte count in human-readable binary units (`GiB`, `MiB`, `KiB`).
#[must_use]
pub fn format_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    const TIB: f64 = 1024.0 * 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if b >= TIB {
        format!("{:.2} TiB", b / TIB)
    } else if b >= GIB {
        format!("{:.2} GiB", b / GIB)
    } else if b >= MIB {
        format!("{:.1} MiB", b / MIB)
    } else if b >= KIB {
        format!("{:.1} KiB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}

/// Formats a Unix timestamp (seconds) as `YYYY-MM-DD` (UTC).
#[must_use]
pub fn format_unix_date(secs: u64) -> String {
    // Howard Hinnant's civil_from_days algorithm (exact, no chrono dependency).
    let days = (secs / 86_400) as i64 + 719_468;
    let era = days.div_euclid(146_097);
    let doe = days.rem_euclid(146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02}")
}

/// Renders a concise summary of subscription metadata (remarks, traffic, expiry).
#[must_use]
pub fn format_subscription_meta(
    meta: &daer_outbound::subscription::SubscriptionMetadata,
) -> Option<String> {
    let mut parts = Vec::new();
    if let Some(remarks) = &meta.remarks {
        parts.push(remarks.clone());
    }
    if let Some(info) = &meta.user_info {
        if let (Some(used), Some(total)) = (info.used(), info.total) {
            let pct = if total > 0 {
                (used as f64 / total as f64) * 100.0
            } else {
                0.0
            };
            parts.push(format!(
                "traffic {} / {} ({pct:.1}%)",
                format_bytes(used),
                format_bytes(total)
            ));
        }
        if let Some(expire) = info.expire
            && expire > 0
        {
            parts.push(format!("expires {}", format_unix_date(expire)));
        }
    } else if let Some(status) = &meta.status {
        parts.push(status.clone());
    }
    (!parts.is_empty()).then(|| parts.join(" | "))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_width_ignores_ansi_and_counts_cjk_double() {
        assert_eq!(display_width("\x1b[32mOK\x1b[0m"), 2);
        assert_eq!(display_width("日本"), 4);
        assert_eq!(display_width("Japan VIP 01"), 12);
    }

    #[test]
    fn formats_unix_date_accurately() {
        assert_eq!(format_unix_date(0), "1970-01-01");
        assert_eq!(format_unix_date(1_802_448_528), "2027-02-12");
    }

    #[test]
    fn formats_bytes_human_readable() {
        assert_eq!(format_bytes(512), "512 B");
        assert_eq!(format_bytes(1024 * 1024 * 1024), "1.00 GiB");
    }

    #[test]
    fn table_renders_aligned_columns() {
        let mut table = Table::new(["#", "NODE", "LATENCY"]).with_align([
            Align::Right,
            Align::Left,
            Align::Right,
        ]);
        table.push_row(["1", "@superman:us-vip-01", "42ms"]);
        table.push_row(["12", "@superman:日本", "120ms"]);
        let rendered = table.render(Style::plain());
        let lines: Vec<&str> = rendered.lines().collect();
        assert_eq!(lines.len(), 4);
        assert!(lines[0].starts_with(" #  NODE"));
        assert!(lines[2].contains(" 1  @superman:us-vip-01"));
        assert!(lines[3].contains("12  @superman:日本"));
    }
}

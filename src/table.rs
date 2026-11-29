//! duf-style table rendering for `cachette cluster status`.
//!
//! Adapted from [muesli/duf](https://github.com/muesli/duf) (MIT): ANSI themes,
//! usage bars coloured by threshold, and multi-column sorting. Rows carry their
//! sort keys alongside their display text, the way duf keeps hidden numeric
//! helper columns, so a `12.0G` cell still sorts by its raw byte count.

use std::cmp::Ordering;
use std::io::IsTerminal;

/// Colour roles from duf's themes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Color {
    Blue,
    Gray,
    Green,
    Yellow,
    Red,
}

impl Color {
    fn index(self) -> usize {
        match self {
            Self::Blue => 0,
            Self::Gray => 1,
            Self::Green => 2,
            Self::Yellow => 3,
            Self::Red => 4,
        }
    }
}

/// An ANSI theme. Every prefix is empty for the `none` theme.
#[derive(Clone, Debug)]
pub struct Theme {
    prefixes: [String; 5],
    reset: String,
}

impl Theme {
    /// * `none`/`off` — no colour.
    /// * `auto` — colour only on a terminal without `NO_COLOR`.
    /// * `dark`/`light`/`ansi` — duf's built-in palettes.
    #[must_use]
    pub fn resolve(name: &str) -> Self {
        let name = match name {
            "auto" => {
                if std::env::var_os("NO_COLOR").is_some() || !std::io::stdout().is_terminal() {
                    "none"
                } else {
                    "dark"
                }
            }
            other => other,
        };
        match name {
            "dark" => Self::from_hex("#71BEF2", "#B9BFCA", "#A8CC8C", "#DBAB79", "#E88388"),
            "light" => Self::from_hex("#000087", "#303030", "#005F00", "#FFAF00", "#D70000"),
            "ansi" => Self {
                prefixes: [
                    String::from("\x1b[94m"),
                    String::from("\x1b[37m"),
                    String::from("\x1b[92m"),
                    String::from("\x1b[93m"),
                    String::from("\x1b[91m"),
                ],
                reset: String::from("\x1b[0m"),
            },
            _ => Self::plain(),
        }
    }

    fn plain() -> Self {
        Self {
            prefixes: std::array::from_fn(|_| String::new()),
            reset: String::new(),
        }
    }

    fn from_hex(blue: &str, gray: &str, green: &str, yellow: &str, red: &str) -> Self {
        let rgb = |hex: &str| {
            let r = u8::from_str_radix(&hex[1..3], 16).unwrap_or(0);
            let g = u8::from_str_radix(&hex[3..5], 16).unwrap_or(0);
            let b = u8::from_str_radix(&hex[5..7], 16).unwrap_or(0);
            format!("\x1b[38;2;{r};{g};{b}m")
        };
        Self {
            prefixes: [rgb(blue), rgb(gray), rgb(green), rgb(yellow), rgb(red)],
            reset: String::from("\x1b[0m"),
        }
    }

    /// Paint one line; no-op when the theme has no colour.
    fn paint(&self, color: Option<Color>, text: &str) -> String {
        match color {
            Some(color) if !self.prefixes[color.index()].is_empty() => {
                format!("{}{}{}", self.prefixes[color.index()], text, self.reset)
            }
            _ => text.to_owned(),
        }
    }

    /// duf's default usage thresholds: 50% yellow, 80% red.
    #[must_use]
    pub fn usage_color(percent: f64) -> Color {
        if percent >= 80.0 {
            Color::Red
        } else if percent >= 50.0 {
            Color::Yellow
        } else {
            Color::Green
        }
    }

    /// duf's default availability thresholds: 1G red, 10G yellow.
    #[must_use]
    pub fn avail_color(bytes: u64) -> Color {
        if bytes < 1 << 30 {
            Color::Red
        } else if bytes < 10 * (1 << 30) {
            Color::Yellow
        } else {
            Color::Green
        }
    }
}

/// One sort key, mirroring duf's hidden numeric helper columns.
#[derive(Clone, Debug)]
pub enum SortKey {
    Text(String),
    Num(f64),
}

impl SortKey {
    fn compare(&self, other: &Self) -> Ordering {
        match (self, other) {
            (Self::Num(a), Self::Num(b)) => a.total_cmp(b),
            (Self::Text(a), Self::Text(b)) => a.cmp(b),
            // Every current table uses one key type per column; if a typo in
            // the caller ever mixes them, use a stable rule instead of
            // comparing a formatted float to arbitrary text.
            (Self::Text(_), Self::Num(_)) => Ordering::Less,
            (Self::Num(_), Self::Text(_)) => Ordering::Greater,
        }
    }
}

/// A display cell with an optional theme colour.
#[derive(Clone, Debug)]
pub struct Cell {
    text: String,
    color: Option<Color>,
    /// Increasingly short forms of the same value, tried in order when the
    /// column is narrower than `text` (e.g. `GiB` -> `GB` -> `G`).
    fallbacks: Vec<String>,
}

impl Cell {
    #[must_use]
    pub fn plain(text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            color: None,
            fallbacks: Vec::new(),
        }
    }

    #[must_use]
    pub fn colored(text: impl Into<String>, color: Color) -> Self {
        Self {
            text: text.into(),
            color: Some(color),
            fallbacks: Vec::new(),
        }
    }

    /// A cell with shorter alternatives, from least to most compact.
    #[must_use]
    pub fn adaptive(text: impl Into<String>, fallbacks: Vec<String>, color: Option<Color>) -> Self {
        Self {
            text: text.into(),
            color,
            fallbacks,
        }
    }
}

/// A table row: display cells plus one sort key per column.
#[derive(Clone, Debug)]
pub struct Row {
    cells: Vec<Cell>,
    keys: Vec<SortKey>,
}

impl Row {
    #[must_use]
    pub fn new(cells: Vec<Cell>, keys: Vec<SortKey>) -> Self {
        Self { cells, keys }
    }
}

/// A duf-style table ready to render.
#[derive(Clone, Debug)]
pub struct Table {
    pub title: String,
    pub headers: Vec<String>,
    /// Lower-case sort names, one per column (e.g. `node`, `used`, `use%`).
    pub ids: Vec<String>,
    pub rows: Vec<Row>,
    /// Right-align flags, one per column.
    pub right: Vec<bool>,
    /// Minimum width of each column. The usage bar keeps enough room for a
    /// 5-cell bar, a space and a 4-character percentage.
    pub min_widths: Vec<usize>,
    /// Columns to shrink first when the terminal is narrow: identity before
    /// name before sizes. The last entry is the most eagerly shrunk.
    pub shrink_order: Vec<usize>,
    /// Columns that absorb spare width so the table fills the terminal.
    pub expand: Vec<usize>,
}

/// `--sort` options for both tables of a status render.
#[derive(Clone, Debug, Default)]
pub struct Options {
    pub theme: String,
    /// Comma-separated keys, optional leading `-` for descending.
    pub sort: Option<String>,
}

/// duf's ASCII bar: whole `#`, a half-cell `#` for the remainder, then `.`.
/// `decimals` is chosen by the caller from available terminal width: 0 gives
/// the narrow `[...] 0%` form, 1-2 add precision when there is room.
#[must_use]
pub fn percent_text(percent: f64, decimals: usize) -> String {
    let shown = percent.clamp(0.0, 100.0);
    // Integer formatting uses half-up: a value exactly between two integers
    // has no further decimal to disambiguate, so round away from zero rather
    // than relying on Rust's ties-to-even.
    let whole = if shown.fract() == 0.5 {
        shown.ceil() as u64
    } else {
        shown.round() as u64
    };
    if decimals == 0 {
        format!("{whole}%")
    } else {
        format!("{shown:.*}%", decimals)
    }
}

pub fn usage_bar(percent: f64, width: usize, decimals: usize) -> String {
    let shown = percent.clamp(0.0, 100.0);
    let reading = percent_text(shown, decimals);
    // With no room for a bar at all, the percentage alone still carries the
    // reading.
    if width == 0 {
        return reading;
    }
    let value = shown / 100.0 * width as f64;
    let filled = value.floor() as usize;
    let half = value - filled as f64 >= 0.5 && filled < width;
    let empty = width.saturating_sub(filled + usize::from(half));
    // The shortest barred form is `[...] 0%` (8 columns); each extra decimal
    // costs one or two more, which the caller only asks for when the terminal
    // is wide enough.
    format!(
        "[{}{}{}] {}",
        "#".repeat(filled),
        if half { "#" } else { "" },
        ".".repeat(empty),
        reading,
    )
}

#[must_use]
pub fn terminal_width() -> usize {
    std::env::var("COLUMNS")
        .ok()
        .and_then(|raw| raw.parse::<usize>().ok())
        .unwrap_or(100)
        .max(60)
}

/// Terminal columns occupied by one char. CJK/fullwidth glyphs and emoji take
/// two, combining marks none. A compact range table avoids a width dependency
/// for node names, which are almost always ASCII.
fn char_width(c: char) -> usize {
    let u = c as u32;
    if (0x0300..=0x036F).contains(&u)
        || (0x1AB0..=0x1AFF).contains(&u)
        || (0x1DC0..=0x1DFF).contains(&u)
        || (0x20D0..=0x20FF).contains(&u)
        || (0xFE20..=0xFE2F).contains(&u)
    {
        return 0;
    }
    if (0x1100..=0x115F).contains(&u)
        || (0x2329..=0x232A).contains(&u)
        || ((0x2E80..=0xA4CF).contains(&u) && u != 0x303F)
        || (0xAC00..=0xD7A3).contains(&u)
        || (0xF900..=0xFAFF).contains(&u)
        || (0xFE10..=0xFE19).contains(&u)
        || (0xFE30..=0xFE6F).contains(&u)
        || (0xFF00..=0xFF60).contains(&u)
        || (0xFFE0..=0xFFE6).contains(&u)
        || (0x1F300..=0x1FAFF).contains(&u)
        || (0x20000..=0x3FFFD).contains(&u)
    {
        2
    } else {
        1
    }
}

fn display_width(text: &str) -> usize {
    text.chars().map(char_width).sum()
}

/// Keep every row on one line: try the cell's shorter forms first, then
/// truncate the shortest one with an ellipsis as a last resort.
fn fit_cell(cell: &Cell, width: usize) -> String {
    let width = width.max(1);
    if display_width(&cell.text) <= width {
        return cell.text.clone();
    }
    for short in &cell.fallbacks {
        if display_width(short) <= width {
            return short.clone();
        }
    }
    let text = cell.fallbacks.last().unwrap_or(&cell.text);
    let limit = width - 1;
    let mut fitted = String::new();
    let mut used = 0;
    for c in text.chars() {
        let w = char_width(c);
        if used + w > limit {
            break;
        }
        fitted.push(c);
        used += w;
    }
    fitted.push('…');
    fitted
}

/// Parse `--sort node,-used` into `(column index, descending)` pairs.
fn parse_sort(spec: Option<&str>, ids: &[String]) -> Vec<(usize, bool)> {
    let Some(spec) = spec else {
        return Vec::new();
    };
    spec.split(',')
        .filter_map(|raw| {
            let raw = raw.trim();
            if raw.is_empty() {
                return None;
            }
            let (name, descending) = raw
                .strip_prefix('-')
                .map_or((raw, false), |rest| (rest, true));
            let name = name.to_ascii_lowercase();
            ids.iter()
                .position(|id| id == &name)
                .map(|index| (index, descending))
        })
        .collect()
}

/// Render one table. Empty tables are omitted, like duf.
pub fn print_table(mut table: Table, opts: &Options) {
    if table.rows.is_empty() {
        return;
    }
    let theme = Theme::resolve(&opts.theme);
    let sort = parse_sort(opts.sort.as_deref(), &table.ids);
    // Stable sort, least-significant key first, gives true multi-column order.
    for &(index, descending) in sort.iter().rev() {
        table.rows.sort_by(|a, b| {
            let order = a
                .keys
                .get(index)
                .zip(b.keys.get(index))
                .map_or(Ordering::Equal, |(left, right)| left.compare(right));
            if descending { order.reverse() } else { order }
        });
    }

    let mut widths: Vec<usize> = table
        .headers
        .iter()
        .map(|header| display_width(header))
        .collect();
    for row in &table.rows {
        for (index, cell) in row.cells.iter().enumerate() {
            if let Some(width) = widths.get_mut(index) {
                *width = (*width).max(display_width(&cell.text));
            }
        }
    }
    // Every rendered line is `sum(w) + 3n + 1` chars wide: two edge chars,
    // `w + 2` per column, and a 3-char (` │ `) separator between columns.
    let line_width = |widths: &[usize]| widths.iter().sum::<usize>() + 3 * widths.len() + 1;
    let max_width = terminal_width();
    // Shrink in the order the caller declared: identity first, then the
    // usage bar, then the name, and only then the numeric size columns.
    // `shrink_order` is most-eager first, so take its first shrinkable entry.
    while line_width(&widths) > max_width {
        let Some(&index) = table.shrink_order.iter().find(|&&index| {
            widths.get(index).copied().unwrap_or(0)
                > table.min_widths.get(index).copied().unwrap_or(1)
        }) else {
            break;
        };
        widths[index] -= 1;
    }
    // Grow the variable columns into spare width so the table fills the
    // terminal; narrow terminals hit the shrink path above instead.
    let spare = max_width.saturating_sub(line_width(&widths));
    if spare > 0 && !table.expand.is_empty() {
        let per = spare / table.expand.len();
        let mut used = 0;
        for (position, &index) in table.expand.iter().enumerate() {
            let share = if position + 1 == table.expand.len() {
                spare - used
            } else {
                per
            };
            if let Some(width) = widths.get_mut(index) {
                *width = width.saturating_add(share);
            }
            used += share;
        }
    }

    let border = |left: &str, mid: &str, right: &str| {
        let parts: Vec<String> = widths.iter().map(|w| "─".repeat(w + 2)).collect();
        format!("{left}{}{right}", parts.join(mid))
    };
    let render_line = |cells: &[Cell]| {
        let parts: Vec<String> = cells
            .iter()
            .enumerate()
            .map(|(index, cell)| {
                let width = widths.get(index).copied().unwrap_or(0);
                let text = if table.right.get(index).copied().unwrap_or(false) {
                    format!("{:>width$}", cell.text, width = width)
                } else {
                    format!("{:<width$}", cell.text, width = width)
                };
                theme.paint(cell.color, &text)
            })
            .collect();
        format!("│ {} │", parts.join(" │ "))
    };
    let render_row = |cells: &[Cell]| {
        let parts: Vec<Cell> = cells
            .iter()
            .enumerate()
            .map(|(index, cell)| Cell {
                text: fit_cell(cell, widths.get(index).copied().unwrap_or(1)),
                color: cell.color,
                fallbacks: Vec::new(),
            })
            .collect();
        println!("{}", render_line(&parts));
    };

    // duf draws one undivided line above the title; column tees start only at
    // the divider below it.
    println!("╭{}╮", "─".repeat(line_width(&widths) - 2));
    // The title cell is wrapped by `│ ` and ` │`, four chars narrower.
    let title_width = line_width(&widths).saturating_sub(4);
    let title: String = table.title.chars().take(title_width).collect();
    println!("│ {title:<title_width$} │");
    // duf separates the title with top-tees, not crosses: `┼` reads as a row
    // of plus signs crowding the heading. Crosses stay below the header.
    println!("{}", border("├", "┬", "┤"));
    let headers: Vec<Cell> = table
        .headers
        .iter()
        .map(|h| Cell::plain(h.clone()))
        .collect();
    render_row(&headers);
    println!("{}", border("├", "┼", "┤"));
    for row in &table.rows {
        render_row(&row.cells);
    }
    println!("{}", border("╰", "┴", "╯"));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn usage_bar_precision_and_minimum() {
        assert_eq!(usage_bar(0.0, 10, 1), "[..........] 0.0%");
        assert_eq!(usage_bar(100.0, 10, 1), "[##########] 100.0%");
        assert_eq!(usage_bar(32.0, 8, 0), "[###.....] 32%");
        assert_eq!(usage_bar(0.0, 3, 0), "[...] 0%");
        assert_eq!(usage_bar(100.0, 3, 0), "[###] 100%");
        assert_eq!(usage_bar(12.5, 0, 0), "13%");
        assert_eq!(usage_bar(12.5, 0, 2), "12.50%");
    }

    #[test]
    fn sort_spec_supports_multiple_descending_keys() {
        let ids = vec![
            String::from("node"),
            String::from("used"),
            String::from("use%"),
        ];
        assert_eq!(
            parse_sort(Some(" -USED,node "), &ids),
            vec![(1, true), (0, false)]
        );
        assert!(parse_sort(Some("bogus"), &ids).is_empty());
    }

    #[test]
    fn wide_characters_count_as_two_columns() {
        assert_eq!(display_width("abc"), 3);
        assert_eq!(display_width("节点"), 4);
        assert_eq!(display_width("a\u{0301}"), 1);
    }

    #[test]
    fn cells_use_fallbacks_before_truncating() {
        let cell = Cell {
            text: String::from("463.7GiB"),
            color: None,
            fallbacks: vec![String::from("463.7GB"), String::from("469G")],
        };
        assert_eq!(fit_cell(&cell, 8), "463.7GiB");
        assert_eq!(fit_cell(&cell, 7), "463.7GB");
        assert_eq!(fit_cell(&cell, 4), "469G");
        assert_eq!(fit_cell(&cell, 2), "4…");
        let plain = Cell::plain("abcdef");
        assert_eq!(fit_cell(&plain, 3), "ab…");
        assert_eq!(fit_cell(&plain, 1), "…");
    }

    #[test]
    fn mixed_keys_have_a_stable_order() {
        assert_eq!(
            SortKey::Text(String::from("x")).compare(&SortKey::Num(1.0)),
            Ordering::Less
        );
        assert_eq!(
            SortKey::Num(1.0).compare(&SortKey::Text(String::from("x"))),
            Ordering::Greater
        );
    }

    #[test]
    fn thresholds_match_duf_defaults() {
        assert_eq!(Theme::usage_color(10.0), Color::Green);
        assert_eq!(Theme::usage_color(50.0), Color::Yellow);
        assert_eq!(Theme::usage_color(80.0), Color::Red);
        assert_eq!(Theme::avail_color(1), Color::Red);
        assert_eq!(Theme::avail_color(1 << 30), Color::Yellow);
        assert_eq!(Theme::avail_color(10 << 30), Color::Green);
    }

    #[test]
    fn none_theme_paints_nothing() {
        let theme = Theme::resolve("none");
        assert_eq!(theme.paint(Some(Color::Red), "x"), "x");
        assert!(
            Theme::resolve("ansi")
                .paint(Some(Color::Red), "x")
                .contains("\x1b[")
        );
    }
}

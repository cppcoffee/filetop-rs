//! ratatui rendering: status bar + sortable file table.

use crate::bpf::RawKey;
use crate::pool::{Dir, PoolEntry, Sort, SortKey};
use ratatui::{
    layout::{Constraint, Direction, Layout, Rect},
    style::{Color, Modifier, Style},
    widgets::{Block, Borders, Cell, Clear, Paragraph, Row, Table, TableState, Wrap},
    Frame,
};

/// Column x-ranges and row y-offsets returned after each draw, used for
/// mouse click detection in the event loop.
#[derive(Default, Clone)]
pub struct ColLayout {
    pub header_y: u16,
    pub data_y: u16,
    pub row_offset: usize,
    pub visible_rows: usize,
    /// (x_start, x_end_exclusive, SortKey) for each column header.
    pub col_ranges: Vec<(u16, u16, SortKey)>,
}

type ColumnDef = (&'static str, u16, SortKey);

// Width 0 means "remaining space".
const COLUMNS: [ColumnDef; 7] = [
    ("PID", 8, SortKey::Pid),
    ("COMM", 16, SortKey::Comm),
    ("READ", 10, SortKey::Read),
    ("WRITE", 10, SortKey::Write),
    ("READS", 7, SortKey::Reads),
    ("WRITES", 7, SortKey::Writes),
    ("FILE", 0, SortKey::File),
];
const SPACING: u16 = 1;

pub fn draw(
    frame: &mut Frame,
    sort: &Sort,
    selected: Option<usize>,
    row_offset: usize,
    show_help: bool,
    search: &str,
    search_input: Option<&str>,
    rows: &[(RawKey, &PoolEntry)],
    total_r: u64,
    total_w: u64,
    interval: u64,
    pid: i32,
    msg: Option<&str>,
) -> ColLayout {
    let show_search = search_input.is_some() || !search.is_empty();
    let constraints = if show_search {
        vec![
            Constraint::Length(1),
            Constraint::Min(0),
            Constraint::Length(1),
        ]
    } else {
        vec![Constraint::Length(1), Constraint::Min(0)]
    };
    let areas = Layout::new(Direction::Vertical, constraints).split(frame.area());

    draw_status(frame, areas[0], total_r, total_w, interval, pid, msg);
    let table_layout = draw_table(frame, areas[1], sort, selected, row_offset, rows);
    if show_search {
        draw_search(frame, areas[2], search, search_input);
    }
    if show_help {
        draw_help(frame);
    }
    table_layout
}

fn draw_status(
    frame: &mut Frame,
    area: Rect,
    total_r: u64,
    total_w: u64,
    interval: u64,
    pid: i32,
    message: Option<&str>,
) {
    let text = message.map(str::to_owned).unwrap_or_else(|| {
        let scope = if pid < 0 {
            "whole system".to_owned()
        } else {
            format!("pid {pid}")
        };
        format!(
            " READ {}/s   WRITE {}/s   ·  {}",
            human(total_r / interval.max(1)),
            human(total_w / interval.max(1)),
            scope,
        )
    });

    frame.render_widget(
        Paragraph::new(text).style(
            Style::default()
                .fg(Color::White)
                .bg(Color::Blue)
                .add_modifier(Modifier::BOLD),
        ),
        area,
    );
}

fn draw_table(
    frame: &mut Frame,
    area: Rect,
    sort: &Sort,
    selected: Option<usize>,
    row_offset: usize,
    rows: &[(RawKey, &PoolEntry)],
) -> ColLayout {
    let (widths, file_width) = column_widths(area.width);
    let table = Table::new(data_rows(rows, selected), widths)
        .header(header_row(sort))
        .column_spacing(SPACING);
    let mut state = TableState::default()
        .with_offset(row_offset)
        .with_selected(selected);
    frame.render_stateful_widget(table, area, &mut state);

    ColLayout {
        header_y: area.y,
        data_y: area.y + 1,
        row_offset: state.offset(),
        visible_rows: area.height.saturating_sub(1) as usize,
        col_ranges: column_ranges(area.x, file_width),
    }
}

fn column_widths(table_width: u16) -> (Vec<Constraint>, u16) {
    let fixed_width: u16 = COLUMNS
        .iter()
        .filter(|(_, width, _)| *width > 0)
        .map(|(_, width, _)| width)
        .sum();
    let spacing_width = (COLUMNS.len() as u16 - 1) * SPACING;
    let file_width = table_width
        .saturating_sub(fixed_width)
        .saturating_sub(spacing_width)
        .max(10);
    let widths = COLUMNS
        .iter()
        .map(|(_, width, _)| Constraint::Length(if *width == 0 { file_width } else { *width }))
        .collect();

    (widths, file_width)
}

fn header_row(sort: &Sort) -> Row<'static> {
    let style = Style::default()
        .fg(Color::Black)
        .bg(Color::Gray)
        .add_modifier(Modifier::BOLD);
    let cells = COLUMNS.iter().map(|(title, _, key)| {
        let arrow = if sort.key == *key {
            if sort.dir == Dir::Desc {
                "▼"
            } else {
                "▲"
            }
        } else {
            " "
        };
        Cell::from(format!("{title}{arrow}")).style(style)
    });

    Row::new(cells).height(1)
}

fn data_rows(rows: &[(RawKey, &PoolEntry)], selected: Option<usize>) -> Vec<Row<'static>> {
    rows.iter()
        .enumerate()
        .map(|(index, (_, entry))| {
            let style = if selected == Some(index) {
                Style::default().add_modifier(Modifier::REVERSED | Modifier::BOLD)
            } else if entry.dimmed {
                Style::default().fg(Color::Gray).add_modifier(Modifier::DIM)
            } else {
                Style::default()
            };
            Row::new(vec![
                Cell::from(entry.pid.to_string()),
                Cell::from(truncate(&entry.comm, 16)),
                Cell::from(human(entry.total_r)),
                Cell::from(human(entry.total_w)),
                Cell::from(entry.total_reads.to_string()),
                Cell::from(entry.total_writes.to_string()),
                Cell::from(entry.path.clone()),
            ])
            .style(style)
        })
        .collect()
}

fn column_ranges(start_x: u16, file_width: u16) -> Vec<(u16, u16, SortKey)> {
    let mut ranges = Vec::with_capacity(COLUMNS.len());
    let mut x = start_x;
    for (index, (_, fixed_width, key)) in COLUMNS.iter().enumerate() {
        let width = if *fixed_width == 0 {
            file_width
        } else {
            *fixed_width
        };
        ranges.push((x, x + width, *key));
        if index + 1 < COLUMNS.len() {
            x += width + SPACING;
        }
    }
    ranges
}

fn draw_search(frame: &mut Frame, area: Rect, search: &str, input: Option<&str>) {
    let text = match input {
        Some(input) => format!(" /{input}_"),
        None => format!(" FILTER /{search}"),
    };
    frame.render_widget(
        Paragraph::new(text).style(Style::default().fg(Color::Black).bg(Color::Gray)),
        area,
    );
}

const HELP_TEXT: &str = "\
Keyboard
  ?              open / close this help
  /              search PID, command, or file
  Enter          apply search
  Esc            cancel search, clear filter, close help, or quit
  q / Ctrl+C     quit
  ↑ / ↓, k / j   move selection and scroll
  Ctrl+U / Ctrl+D page up / page down
  gg / G         jump to top / bottom
  r / w          sort by read / write bytes
  R / W          sort by read / write operations
  p / c / t      sort by PID / command / file
  Tab            reverse sort direction
  s              export the current pool to CSV

Mouse
  Wheel          move selection and scroll
  Header click   sort by column
  Row click      select row";

fn draw_help(frame: &mut Frame) {
    let area = centered_rect(frame.area(), 62, 20);
    let block = Block::default()
        .title(" Shortcuts ")
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::Gray));
    let help = Paragraph::new(HELP_TEXT)
        .style(Style::default().fg(Color::White).bg(Color::Black))
        .block(block)
        .wrap(Wrap { trim: false });

    frame.render_widget(Clear, area);
    frame.render_widget(help, area);
}

fn centered_rect(area: Rect, width: u16, height: u16) -> Rect {
    let width = width.min(area.width);
    let height = height.min(area.height);
    Rect::new(
        area.x + area.width.saturating_sub(width) / 2,
        area.y + area.height.saturating_sub(height) / 2,
        width,
        height,
    )
}

fn human(n: u64) -> String {
    const UNITS: [&str; 5] = ["B", "K", "M", "G", "T"];
    let mut value = n as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{n}B")
    } else {
        format!("{value:.1}{}", UNITS[unit])
    }
}

fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_string();
    }
    let mut truncated: String = s.chars().take(max - 1).collect();
    truncated.push('…');
    truncated
}

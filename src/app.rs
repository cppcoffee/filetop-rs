//! Application state and event loop.

use crate::bpf::{self, load_and_attach, read_map, BpfVal, RawKey};
use crate::csv;
use crate::pool::{self, refresh, sorted_filtered, DeltaEntry, Pool, Sort, SortKey};
use crate::ui::{Action, UiState};
use crate::view::{self, ColLayout};
use anyhow::Result;
use crossterm::event::{self, Event};
use libbpf_rs::{Link, MapHandle};
use ratatui::{backend::CrosstermBackend, Terminal};
use std::collections::HashMap;
use std::io;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use std::time::{Duration, Instant};

pub type AppTerminal = Terminal<CrosstermBackend<io::Stdout>>;

pub struct AppConfig {
    pub pid: i32,
    pub interval: u64,
    pub sort: SortKey,
    pub purge_after: Duration,
}

pub struct App {
    config: AppConfig,
    counts: MapHandle,
    _links: Vec<Link>,
    exit_requested: Arc<AtomicBool>,
    ui: UiState,
    pool: Pool,
    previous: HashMap<RawKey, BpfVal>,
    total_r: u64,
    total_w: u64,
    tick_duration: Duration,
    last_tick: Instant,
    status: Option<(String, Instant)>,
}

impl App {
    pub fn new(config: AppConfig) -> Result<Self> {
        let exit_requested = register_exit_signals()?;
        let (counts, links) = load_and_attach(config.pid)?;
        let previous = read_map(&counts);
        let tick_duration = Duration::from_secs(config.interval);
        let ui = UiState::new(Sort {
            key: config.sort,
            dir: pool::Dir::Desc,
        });

        Ok(Self {
            config,
            counts,
            _links: links,
            exit_requested,
            ui,
            pool: Pool::new(),
            previous,
            total_r: 0,
            total_w: 0,
            tick_duration,
            last_tick: Instant::now(),
            status: None,
        })
    }

    pub fn run(&mut self, terminal: &mut AppTerminal) -> Result<()> {
        self.refresh_stats();
        let mut dirty = true;
        let mut layout = ColLayout::default();

        while !self.exit_requested.load(Ordering::Relaxed) {
            if dirty {
                dirty = false;
                layout = self.draw(terminal)?;
            }
            let poll_timeout = self
                .tick_duration
                .checked_sub(self.last_tick.elapsed())
                .unwrap_or(Duration::ZERO);

            if event::poll(poll_timeout)? {
                let event = event::read()?;
                if self.handle_event(event, &layout) {
                    break;
                }
                dirty = true;
            }

            if self.last_tick.elapsed() >= self.tick_duration {
                self.refresh_stats();
                dirty = true;
            }
        }
        Ok(())
    }

    fn draw(&mut self, terminal: &mut AppTerminal) -> Result<ColLayout> {
        let rows = sorted_filtered(&self.pool, &self.ui.sort, |entry| {
            matches_search(entry, &self.ui.search)
        });
        self.ui.set_row_count(rows.len());

        let message = self
            .status
            .as_ref()
            .filter(|(_, expires_at)| Instant::now() < *expires_at)
            .map(|(message, _)| message.as_str());

        let mut layout = ColLayout::default();
        terminal.draw(|frame| {
            layout = view::draw(
                frame,
                &self.ui.sort,
                self.ui.selected,
                self.ui.offset,
                self.ui.show_help,
                &self.ui.search,
                self.ui.search_input.as_deref(),
                &rows,
                self.total_r,
                self.total_w,
                self.config.interval,
                self.config.pid,
                message,
            );
        })?;
        self.ui.offset = layout.row_offset;
        Ok(layout)
    }

    fn handle_event(&mut self, event: Event, layout: &ColLayout) -> bool {
        match event {
            Event::Key(key) => match self.ui.handle_key(key) {
                Action::Quit => return true,
                Action::DumpCsv => {
                    let message = match csv::dump(&self.pool) {
                        Ok(path) => format!("CSV saved → {}", path.display()),
                        Err(error) => format!("CSV error: {error}"),
                    };
                    self.status = Some((message, Instant::now() + Duration::from_secs(3)));
                }
                Action::MoveUp => self.move_up(layout.visible_rows),
                Action::MoveDown => self.move_down(layout.visible_rows),
                Action::PageUp => self.page_up(layout.visible_rows),
                Action::PageDown => self.page_down(layout.visible_rows),
                Action::JumpTop => self.jump_top(),
                Action::JumpBottom => self.jump_bottom(layout.visible_rows),
                Action::None => {}
            },
            Event::Mouse(mouse) => {
                self.ui
                    .handle_mouse(mouse, layout.header_y, layout.data_y, &layout.col_ranges)
            }
            _ => {}
        }
        false
    }

    fn refresh_stats(&mut self) {
        self.last_tick = Instant::now();
        let snapshot = read_map(&self.counts);
        let mut delta: HashMap<RawKey, DeltaEntry> = HashMap::new();
        self.total_r = 0;
        self.total_w = 0;

        for (id, value) in &snapshot {
            let previous = self.previous.get(id).copied().unwrap_or_default();
            let read_bytes = counter_delta(value.r, previous.r);
            let write_bytes = counter_delta(value.w, previous.w);
            let reads = counter_delta(value.reads, previous.reads);
            let writes = counter_delta(value.writes, previous.writes);

            self.total_r = self.total_r.saturating_add(read_bytes);
            self.total_w = self.total_w.saturating_add(write_bytes);
            if read_bytes == 0 && write_bytes == 0 && reads == 0 && writes == 0 {
                continue;
            }

            delta.insert(
                *id,
                DeltaEntry {
                    r: read_bytes,
                    w: write_bytes,
                    reads,
                    writes,
                    comm: bpf::bytes_to_str(&value.comm),
                    path: bpf::bytes_to_str(&value.name),
                },
            );
        }

        self.previous = snapshot;
        refresh(
            &mut self.pool,
            &delta,
            Instant::now(),
            self.config.purge_after,
        );
    }

    fn move_up(&mut self, visible_rows: usize) {
        let next = self.ui.selected.unwrap_or(0).saturating_sub(1);
        self.ui.selected = Some(next);
        self.keep_selected_visible(visible_rows);
    }

    fn move_down(&mut self, visible_rows: usize) {
        if self.ui.row_count == 0 {
            return;
        }
        let max = self.ui.row_count - 1;
        let next = self
            .ui
            .selected
            .map_or(0, |selected| (selected + 1).min(max));
        self.ui.selected = Some(next);
        self.keep_selected_visible(visible_rows);
    }

    fn page_up(&mut self, visible_rows: usize) {
        let step = page_step(visible_rows);
        let current = self.ui.selected.unwrap_or(0);
        let next = current.saturating_sub(step);
        self.ui.selected = Some(next);
        self.keep_selected_visible(visible_rows);
    }

    fn page_down(&mut self, visible_rows: usize) {
        if self.ui.row_count == 0 {
            return;
        }
        let step = page_step(visible_rows);
        let max = self.ui.row_count - 1;
        let current = self.ui.selected.unwrap_or(0);
        let next = (current + step).min(max);
        self.ui.selected = Some(next);
        self.keep_selected_visible(visible_rows);
    }

    fn jump_top(&mut self) {
        self.ui.selected = (self.ui.row_count > 0).then_some(0);
        self.ui.offset = 0;
    }

    fn jump_bottom(&mut self, visible_rows: usize) {
        if self.ui.row_count == 0 {
            return;
        }
        let max = self.ui.row_count - 1;
        self.ui.selected = Some(max);
        self.keep_selected_visible(visible_rows);
    }

    fn keep_selected_visible(&mut self, visible_rows: usize) {
        let Some(selected) = self.ui.selected else {
            return;
        };
        let page = visible_rows.max(1);
        if selected < self.ui.offset {
            self.ui.offset = selected;
            return;
        }
        let bottom = self.ui.offset.saturating_add(page.saturating_sub(1));
        if selected > bottom {
            self.ui.offset = selected.saturating_sub(page.saturating_sub(1));
        }
    }
}

fn page_step(visible_rows: usize) -> usize {
    (visible_rows / 2).max(1)
}

fn matches_search(entry: &pool::PoolEntry, query: &str) -> bool {
    query.is_empty()
        || entry.pid.to_string().contains(query)
        || contains_ignore_ascii_case(&entry.comm, query)
        || contains_ignore_ascii_case(&entry.path, query)
}

fn contains_ignore_ascii_case(value: &str, query: &str) -> bool {
    value
        .as_bytes()
        .windows(query.len())
        .any(|window| window.eq_ignore_ascii_case(query.as_bytes()))
}

fn register_exit_signals() -> Result<Arc<AtomicBool>> {
    let exit_requested = Arc::new(AtomicBool::new(false));
    for signal in [
        signal_hook::consts::SIGINT,
        signal_hook::consts::SIGTERM,
        signal_hook::consts::SIGHUP,
    ] {
        signal_hook::flag::register(signal, Arc::clone(&exit_requested))?;
    }
    Ok(exit_requested)
}

fn counter_delta(current: u64, previous: u64) -> u64 {
    if current >= previous {
        current - previous
    } else {
        current
    }
}

#[cfg(test)]
mod tests {
    use super::{counter_delta, matches_search, page_step};
    use crate::pool::PoolEntry;
    use std::time::Instant;

    #[test]
    fn search_matches_pid_command_and_file() {
        let entry = PoolEntry {
            pid: 1234,
            r: 0,
            w: 0,
            reads: 0,
            writes: 0,
            total_r: 0,
            total_w: 0,
            total_reads: 0,
            total_writes: 0,
            path: "/srv/NGINX/access.log".into(),
            comm: "Worker".into(),
            last_seen: Instant::now(),
            dimmed: false,
        };

        assert!(matches_search(&entry, "123"));
        assert!(matches_search(&entry, "worker"));
        assert!(matches_search(&entry, "nginx"));
        assert!(!matches_search(&entry, "mysql"));
    }

    #[test]
    fn counter_delta_handles_lru_reinsertion() {
        assert_eq!(counter_delta(15, 10), 5);
        assert_eq!(counter_delta(3, 10), 3);
    }

    #[test]
    fn page_step_uses_half_a_page() {
        assert_eq!(page_step(0), 1);
        assert_eq!(page_step(1), 1);
        assert_eq!(page_step(10), 5);
    }
}

//! filetop-rs: interactive per-file read/write top powered by eBPF.
//! Modelled after bcc/tools/filetop.py; uses ratatui for the TUI.

mod app;
mod bpf;
mod csv;
mod pool;
mod ui;
mod view;

use anyhow::Result;
use app::{App, AppConfig, AppTerminal};
use clap::Parser;
use crossterm::{
    cursor::Show,
    event::{DisableMouseCapture, EnableMouseCapture},
    execute,
    terminal::{disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen},
};
use ratatui::{backend::CrosstermBackend, Terminal};
use std::io;
use std::time::Duration;

use pool::SortKey;

struct TerminalGuard;

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        restore_terminal();
    }
}

struct TerminalSession {
    terminal: AppTerminal,
    _guard: TerminalGuard,
}

impl TerminalSession {
    fn enter() -> Result<Self> {
        enable_raw_mode()?;
        let guard = TerminalGuard;
        let mut stdout = io::stdout();
        execute!(stdout, EnterAlternateScreen, EnableMouseCapture)?;
        let terminal = Terminal::new(CrosstermBackend::new(stdout))?;

        let original_hook = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            restore_terminal();
            original_hook(info);
        }));

        Ok(Self {
            terminal,
            _guard: guard,
        })
    }

    fn terminal(&mut self) -> &mut AppTerminal {
        &mut self.terminal
    }
}

fn restore_terminal() {
    let _ = disable_raw_mode();
    let _ = execute!(
        io::stdout(),
        LeaveAlternateScreen,
        DisableMouseCapture,
        Show
    );
}

#[derive(Parser, Debug)]
#[command(version, about = "eBPF per-file read/write top")]
struct Args {
    /// Trace only this pid (-1 = whole system).
    #[arg(short, long, default_value_t = -1)]
    pid: i32,
    /// Refresh interval in seconds.
    #[arg(short, long, default_value_t = 2)]
    interval: u64,
    /// Remove inactive items after this many seconds.
    #[arg(long, default_value_t = 30)]
    purge_after: u64,
    /// Initial sort column: read, write, reads, writes, pid, comm, file.
    #[arg(short, long, default_value = "read")]
    sort: SortKeyArg,
}

impl From<Args> for AppConfig {
    fn from(args: Args) -> Self {
        Self {
            pid: args.pid,
            interval: args.interval,
            sort: args.sort.0,
            purge_after: Duration::from_secs(args.purge_after),
        }
    }
}

#[derive(Clone, Debug)]
struct SortKeyArg(SortKey);

impl std::str::FromStr for SortKeyArg {
    type Err = String;

    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        Ok(SortKeyArg(match s.to_ascii_lowercase().as_str() {
            "read" | "r" => SortKey::Read,
            "write" | "w" => SortKey::Write,
            "reads" | "#r" => SortKey::Reads,
            "writes" | "#w" => SortKey::Writes,
            "pid" => SortKey::Pid,
            "comm" => SortKey::Comm,
            "file" | "path" => SortKey::File,
            other => return Err(format!("unknown sort key: {other}")),
        }))
    }
}

fn main() -> Result<()> {
    let mut app = App::new(Args::parse().into())?;
    let mut terminal = TerminalSession::enter()?;
    app.run(terminal.terminal())
}

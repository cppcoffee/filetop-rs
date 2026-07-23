//! UI state: sort, row selection, keyboard / mouse handling.

use crate::pool::{Dir, Sort, SortKey};
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers, MouseButton, MouseEvent, MouseEventKind};

pub enum Action {
    None,
    Quit,
    DumpCsv,
    MoveUp,
    MoveDown,
    PageUp,
    PageDown,
    JumpTop,
    JumpBottom,
}

pub struct UiState {
    pub sort: Sort,
    pub selected: Option<usize>,
    pub row_count: usize,
    pub offset: usize,
    pub show_help: bool,
    pub search: String,
    pub search_input: Option<String>,
    pending_g: bool,
}

impl UiState {
    pub fn new(sort: Sort) -> Self {
        Self {
            sort,
            selected: None,
            row_count: 0,
            offset: 0,
            show_help: false,
            search: String::new(),
            search_input: None,
            pending_g: false,
        }
    }

    pub fn set_row_count(&mut self, row_count: usize) {
        self.row_count = row_count;
        if row_count == 0 {
            self.selected = None;
            self.offset = 0;
        } else if self.selected.is_some_and(|selected| selected >= row_count) {
            self.selected = Some(row_count - 1);
        }
    }

    fn select_previous(&mut self) {
        self.selected = Some(
            self.selected
                .map_or(0, |selected| selected.saturating_sub(1)),
        );
    }

    fn select_next(&mut self) {
        if self.row_count == 0 {
            return;
        }
        let max = self.row_count - 1;
        self.selected = Some(self.selected.map_or(0, |selected| (selected + 1).min(max)));
    }

    pub fn handle_key(&mut self, key: KeyEvent) -> Action {
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
            return Action::Quit;
        }
        if self.show_help {
            self.pending_g = false;
            return match key.code {
                KeyCode::Char('?') | KeyCode::Esc => {
                    self.show_help = false;
                    Action::None
                }
                KeyCode::Char('q') => Action::Quit,
                _ => Action::None,
            };
        }
        if let Some(input) = &mut self.search_input {
            self.pending_g = false;
            return match key.code {
                KeyCode::Enter => {
                    self.search = std::mem::take(input);
                    self.search_input = None;
                    self.selected = None;
                    self.offset = 0;
                    Action::None
                }
                KeyCode::Esc => {
                    self.search_input = None;
                    Action::None
                }
                KeyCode::Backspace => {
                    input.pop();
                    Action::None
                }
                KeyCode::Char(character)
                    if !key
                        .modifiers
                        .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT) =>
                {
                    input.push(character);
                    Action::None
                }
                _ => Action::None,
            };
        }
        let was_pending_g = self.pending_g;
        self.pending_g = false;

        match key.code {
            KeyCode::Char('/') => {
                self.search_input = Some(String::new());
                Action::None
            }
            KeyCode::Char('?') => {
                self.show_help = true;
                Action::None
            }
            KeyCode::Char('q') => Action::Quit,
            KeyCode::Esc if !self.search.is_empty() => {
                self.search.clear();
                self.selected = None;
                self.offset = 0;
                Action::None
            }
            KeyCode::Esc => Action::Quit,
            KeyCode::Char('s') => Action::DumpCsv,
            KeyCode::Char('r') => {
                self.sort.key = SortKey::Read;
                Action::None
            }
            KeyCode::Char('w') => {
                self.sort.key = SortKey::Write;
                Action::None
            }
            KeyCode::Char('R') => {
                self.sort.key = SortKey::Reads;
                Action::None
            }
            KeyCode::Char('W') => {
                self.sort.key = SortKey::Writes;
                Action::None
            }
            KeyCode::Char('p') => {
                self.sort.key = SortKey::Pid;
                Action::None
            }
            KeyCode::Char('c') => {
                self.sort.key = SortKey::Comm;
                Action::None
            }
            KeyCode::Char('t') => {
                self.sort.key = SortKey::File;
                Action::None
            }
            KeyCode::Tab => {
                self.sort.flip();
                Action::None
            }
            KeyCode::Up | KeyCode::Char('k') => Action::MoveUp,
            KeyCode::Down | KeyCode::Char('j') => Action::MoveDown,
            KeyCode::Char('G') => Action::JumpBottom,
            KeyCode::Char('g') if key.modifiers == KeyModifiers::SHIFT => Action::JumpBottom,
            KeyCode::Char('g') if key.modifiers.is_empty() && was_pending_g => Action::JumpTop,
            KeyCode::Char('g') if key.modifiers.is_empty() => {
                self.pending_g = true;
                Action::None
            }
            KeyCode::Char('u') if key.modifiers.contains(KeyModifiers::CONTROL) => Action::PageUp,
            KeyCode::Char('d') if key.modifiers.contains(KeyModifiers::CONTROL) => Action::PageDown,
            _ => Action::None,
        }
    }

    /// `col_ranges`: list of `(x_start, x_end_exclusive, SortKey)` for each column.
    pub fn handle_mouse(
        &mut self,
        mouse: MouseEvent,
        header_y: u16,
        data_y: u16,
        col_ranges: &[(u16, u16, SortKey)],
    ) {
        if self.show_help || self.search_input.is_some() {
            return;
        }

        match mouse.kind {
            MouseEventKind::ScrollUp => {
                self.select_previous();
                return;
            }
            MouseEventKind::ScrollDown => {
                self.select_next();
                return;
            }
            MouseEventKind::Down(MouseButton::Left) => {}
            _ => return,
        }

        if mouse.row == header_y {
            for &(x0, x1, key) in col_ranges {
                if mouse.column >= x0 && mouse.column < x1 {
                    if self.sort.key == key {
                        self.sort.flip();
                    } else {
                        self.sort.key = key;
                        self.sort.dir = Dir::Desc;
                    }
                    return;
                }
            }
        } else if mouse.row >= data_y {
            let idx = self.offset + (mouse.row - data_y) as usize;
            if idx < self.row_count {
                self.selected = Some(idx);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mouse(kind: MouseEventKind, row: u16) -> MouseEvent {
        MouseEvent {
            kind,
            column: 0,
            row,
            modifiers: KeyModifiers::NONE,
        }
    }

    #[test]
    fn help_is_modal_and_escape_closes_it() {
        let mut ui = UiState::new(Sort {
            key: SortKey::Read,
            dir: Dir::Desc,
        });

        ui.handle_key(KeyEvent::new(KeyCode::Char('?'), KeyModifiers::NONE));
        assert!(ui.show_help);
        ui.handle_key(KeyEvent::new(KeyCode::Char('w'), KeyModifiers::NONE));
        assert_eq!(ui.sort.key, SortKey::Read);
        let action = ui.handle_key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE));
        assert!(!ui.show_help);
        assert!(matches!(action, Action::None));
    }

    #[test]
    fn slash_search_applies_and_escape_clears_filter() {
        let mut ui = UiState::new(Sort {
            key: SortKey::Read,
            dir: Dir::Desc,
        });

        ui.handle_key(KeyEvent::new(KeyCode::Char('/'), KeyModifiers::NONE));
        ui.handle_key(KeyEvent::new(KeyCode::Char('N'), KeyModifiers::NONE));
        ui.handle_key(KeyEvent::new(KeyCode::Char('g'), KeyModifiers::NONE));
        ui.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
        assert_eq!(ui.search, "Ng");
        assert!(ui.search_input.is_none());

        let action = ui.handle_key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE));
        assert!(ui.search.is_empty());
        assert!(matches!(action, Action::None));
    }

    #[test]
    fn wheel_and_click_follow_scroll_offset() {
        let mut ui = UiState::new(Sort {
            key: SortKey::Read,
            dir: Dir::Desc,
        });
        ui.set_row_count(10);

        ui.handle_mouse(mouse(MouseEventKind::ScrollDown, 0), 1, 2, &[]);
        ui.handle_mouse(mouse(MouseEventKind::ScrollDown, 0), 1, 2, &[]);
        assert_eq!(ui.selected, Some(1));

        ui.offset = 5;
        ui.handle_mouse(mouse(MouseEventKind::Down(MouseButton::Left), 4), 1, 2, &[]);
        assert_eq!(ui.selected, Some(7));
    }

    #[test]
    fn ctrl_u_and_ctrl_d_emit_paging_actions() {
        let mut ui = UiState::new(Sort {
            key: SortKey::Read,
            dir: Dir::Desc,
        });

        let action = ui.handle_key(KeyEvent::new(KeyCode::Char('u'), KeyModifiers::CONTROL));
        assert!(matches!(action, Action::PageUp));

        let action = ui.handle_key(KeyEvent::new(KeyCode::Char('d'), KeyModifiers::CONTROL));
        assert!(matches!(action, Action::PageDown));
    }

    #[test]
    fn j_and_k_emit_move_actions() {
        let mut ui = UiState::new(Sort {
            key: SortKey::Read,
            dir: Dir::Desc,
        });

        let action = ui.handle_key(KeyEvent::new(KeyCode::Char('j'), KeyModifiers::NONE));
        assert!(matches!(action, Action::MoveDown));

        let action = ui.handle_key(KeyEvent::new(KeyCode::Char('k'), KeyModifiers::NONE));
        assert!(matches!(action, Action::MoveUp));
    }

    #[test]
    fn gg_and_g_emit_jump_actions() {
        let mut ui = UiState::new(Sort {
            key: SortKey::Read,
            dir: Dir::Desc,
        });

        let action = ui.handle_key(KeyEvent::new(KeyCode::Char('g'), KeyModifiers::NONE));
        assert!(matches!(action, Action::None));

        let action = ui.handle_key(KeyEvent::new(KeyCode::Char('g'), KeyModifiers::NONE));
        assert!(matches!(action, Action::JumpTop));

        let action = ui.handle_key(KeyEvent::new(KeyCode::Char('G'), KeyModifiers::SHIFT));
        assert!(matches!(action, Action::JumpBottom));
    }
}

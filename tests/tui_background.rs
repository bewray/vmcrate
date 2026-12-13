use crossterm::event::KeyCode;
use crossterm::style::Color;
use vmcrate::commands::tui::{
    FilterAction, backdrop_fits, backdrop_offset, backdrop_visible, filter_key, selection_prefix,
    separator_width, state_color, state_text, theme,
};

#[test]
fn backdrop_is_centered() {
    assert_eq!(backdrop_offset(100, 60), (15, 16));
    assert_eq!(backdrop_offset(40, 34), (0, 3));
    assert_eq!(backdrop_offset(100, 34), (15, 3));
    assert_eq!(backdrop_offset(30, 34), (0, 3));
}

#[test]
fn backdrop_placement_keeps_all_lines_above_footer() {
    for height in [34, 35, 40, 60, 200] {
        let (_, y_start) = backdrop_offset(100, height);
        let y_end = y_start + 29;
        assert!(y_end <= height - 2, "height={height}, y={y_start}");
        assert!(y_end < height - 1);
    }
    assert_eq!(backdrop_offset(100, 200).1, 86);
}

#[test]
fn backdrop_skips_terminals_too_small_for_the_art() {
    for height in 0..34 {
        assert!(!backdrop_fits(height), "height={height}");
    }
    assert!(backdrop_fits(34));
}

#[test]
fn state_text_never_renders_a_question_mark() {
    for state in ["?", "unknown", "UNKNOWN"] {
        assert_eq!(state_text(state), "UNKNOWN");
        assert_eq!(state_color(state), theme::MUTED);
    }
    assert_eq!(state_text("stopped"), "stopped");
}

#[test]
fn backdrop_visibility_depends_on_log_and_filter_only() {
    assert!(backdrop_visible(false, ""));
    assert!(!backdrop_visible(true, ""));
    assert!(!backdrop_visible(false, "x"));
}

#[test]
fn filter_key_handles_text_backspace_escape_and_enter() {
    let mut filter = String::new();
    assert_eq!(
        filter_key(&mut filter, KeyCode::Char('A')),
        FilterAction::Changed
    );
    assert_eq!(
        filter_key(&mut filter, KeyCode::Char('b')),
        FilterAction::Changed
    );
    assert_eq!(filter, "Ab");
    assert_eq!(
        filter_key(&mut filter, KeyCode::Backspace),
        FilterAction::Changed
    );
    assert_eq!(filter, "A");
    assert_eq!(filter_key(&mut filter, KeyCode::Enter), FilterAction::Apply);
    assert_eq!(filter_key(&mut filter, KeyCode::Esc), FilterAction::Cancel);
    assert!(filter.is_empty());
}

#[test]
fn backdrop_asset_is_thirty_lines_of_braille_and_spaces() {
    let art = include_str!("../docs/assets/tui-bg.txt");
    let lines: Vec<_> = art.lines().collect();
    assert_eq!(lines.len(), 30);
    for line in lines {
        assert!(line.chars().count() <= 70);
        assert!(
            line.chars()
                .all(|c| c == ' ' || ('\u{2800}'..='\u{28ff}').contains(&c))
        );
        assert!(!line.chars().any(char::is_control));
    }
}

#[test]
fn palette_constants_match_design() {
    assert_eq!(
        theme::ACCENT,
        Color::Rgb {
            r: 217,
            g: 119,
            b: 87
        }
    );
    assert_eq!(
        theme::TEXT,
        Color::Rgb {
            r: 236,
            g: 230,
            b: 220
        }
    );
    assert_eq!(
        theme::MUTED,
        Color::Rgb {
            r: 120,
            g: 113,
            b: 108
        }
    );
    assert_eq!(
        theme::DIM,
        Color::Rgb {
            r: 95,
            g: 88,
            b: 82
        }
    );
}

#[test]
fn vm_states_map_to_accent_or_muted() {
    assert_eq!(state_color("RUNNING"), theme::ACCENT);
    assert_eq!(state_color("stopped"), theme::MUTED);
    assert_eq!(state_color("?"), theme::MUTED);
}

#[test]
fn selection_marker_format_is_stable() {
    assert_eq!(selection_prefix(true), "▸ ");
    assert_eq!(selection_prefix(false), "  ");
}

#[test]
fn separator_uses_content_width() {
    assert_eq!(separator_width(80), 80);
    assert_eq!(separator_width(0), 0);
}

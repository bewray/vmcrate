//! Block art generated from the kraken logo via `scripts/generate-mascot.sh`.
//! Regenerate with `sh scripts/generate-mascot.sh`; no converter is needed at runtime.
pub const WIDTH: usize = 24;
pub const HEIGHT: usize = 12;

pub fn lines(no_color: bool) -> std::str::Lines<'static> {
    if no_color {
        include_str!("../../docs/assets/mascot-mono.txt").lines()
    } else {
        include_str!("../../docs/assets/mascot-color.ansi").lines()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_art_fits_the_dashboard() {
        for no_color in [false, true] {
            let rows: Vec<_> = lines(no_color).collect();
            assert_eq!(rows.len(), HEIGHT);
            for row in rows {
                let mut visible = 0;
                let mut escape = false;
                for c in row.chars() {
                    if c == '\x1b' {
                        assert!(
                            !no_color,
                            "monochrome art must not contain escape sequences"
                        );
                        escape = true;
                    } else if escape {
                        if c == 'm' {
                            escape = false;
                        }
                    } else {
                        assert!(!c.is_control());
                        visible += 1;
                    }
                }
                assert!(!escape);
                assert_eq!(visible, WIDTH);
            }
        }
    }
}

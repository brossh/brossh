
















use alacritty_frontend::config::color::Colors;
use alacritty_frontend::display::color::List;
use alacritty_terminal::vte::ansi::NamedColor;
use egui_term::ColorPalette;


pub fn names() -> impl Iterator<Item = &'static str> {
    iterm2_color_schemes::SCHEMES.iter().map(|(n, _)| *n)
}



pub fn matching(query: &str) -> Vec<&'static str> {
    use nucleo_matcher::pattern::{CaseMatching, Normalization, Pattern};
    use nucleo_matcher::{Config, Matcher};
    let pattern = Pattern::parse(query, CaseMatching::Smart, Normalization::Smart);
    let mut matcher = Matcher::new(Config::DEFAULT);
    pattern
        .match_list(names(), &mut matcher)
        .into_iter()
        .map(|(name, _)| name)
        .collect()
}

#[derive(serde::Deserialize, Default)]
struct SchemeFile {
    #[serde(default)]
    colors: Colors,
}


fn scheme_list(name: &str) -> Result<List, String> {
    let text = audit::observe(
        iterm2_color_schemes::scheme(name).ok_or_else(|| format!("no palette named {name:?}")),
        "gui",
        "scheme_list",
        file!(),
        line!(),
    )?;
    let file: SchemeFile = audit::observe(
        audit::observe(
            toml::from_str(text).map_err(|e| format!("palette {name:?}: {e}")),
            "gui",
            "scheme_list",
            file!(),
            line!(),
        ),
        "gui",
        "scheme_list",
        file!(),
        line!(),
    )?;
    audit::observe(
        Ok(List::from(&file.colors)),
        "gui",
        "scheme_list",
        file!(),
        line!(),
    )
}


pub fn console_to_ansi(i: u8) -> u8 {
    (i & 8) | ((i & 1) << 2) | (i & 2) | ((i & 4) >> 2)
}


pub fn parse_attribute(text: &str) -> Result<(u8, u8), String> {
    let t = text.trim();
    let byte = audit::observe(
        (t.len() == 2)
            .then(|| u8::from_str_radix(t, 16).ok())
            .flatten()
            .ok_or_else(|| format!("{text:?} is not a two-digit hex attribute like 07")),
        "gui",
        "parse_attribute",
        file!(),
        line!(),
    )?;
    audit::observe(
        Ok((console_to_ansi(byte & 0x0f), console_to_ansi(byte >> 4))),
        "gui",
        "parse_attribute",
        file!(),
        line!(),
    )
}

fn sixteen(p: &ColorPalette) -> [String; 16] {
    [
        p.black.clone(),
        p.red.clone(),
        p.green.clone(),
        p.yellow.clone(),
        p.blue.clone(),
        p.magenta.clone(),
        p.cyan.clone(),
        p.white.clone(),
        p.bright_black.clone(),
        p.bright_red.clone(),
        p.bright_green.clone(),
        p.bright_yellow.clone(),
        p.bright_blue.clone(),
        p.bright_magenta.clone(),
        p.bright_cyan.clone(),
        p.bright_white.clone(),
    ]
}



pub fn palette(name: &str, attribute: &str) -> Result<ColorPalette, String> {
    let mut p = if name.trim().is_empty() {
        ColorPalette::default()
    } else {
        let l = audit::observe(scheme_list(name.trim()), "gui", "palette", file!(), line!())?;
        let hex = |c: NamedColor| l[c].to_string();
        ColorPalette {
            foreground: hex(NamedColor::Foreground),
            background: hex(NamedColor::Background),
            black: hex(NamedColor::Black),
            red: hex(NamedColor::Red),
            green: hex(NamedColor::Green),
            yellow: hex(NamedColor::Yellow),
            blue: hex(NamedColor::Blue),
            magenta: hex(NamedColor::Magenta),
            cyan: hex(NamedColor::Cyan),
            white: hex(NamedColor::White),
            bright_black: hex(NamedColor::BrightBlack),
            bright_red: hex(NamedColor::BrightRed),
            bright_green: hex(NamedColor::BrightGreen),
            bright_yellow: hex(NamedColor::BrightYellow),
            bright_blue: hex(NamedColor::BrightBlue),
            bright_magenta: hex(NamedColor::BrightMagenta),
            bright_cyan: hex(NamedColor::BrightCyan),
            bright_white: hex(NamedColor::BrightWhite),
            bright_foreground: Some(hex(NamedColor::BrightForeground)),
            dim_foreground: hex(NamedColor::DimForeground),
            dim_black: hex(NamedColor::DimBlack),
            dim_red: hex(NamedColor::DimRed),
            dim_green: hex(NamedColor::DimGreen),
            dim_yellow: hex(NamedColor::DimYellow),
            dim_blue: hex(NamedColor::DimBlue),
            dim_magenta: hex(NamedColor::DimMagenta),
            dim_cyan: hex(NamedColor::DimCyan),
            dim_white: hex(NamedColor::DimWhite),
        }
    };
    let (fg, bg) = audit::observe(
        parse_attribute(attribute),
        "gui",
        "palette",
        file!(),
        line!(),
    )?;
    let colors = sixteen(&p);
    p.foreground = colors[usize::from(fg)].clone();
    p.background = colors[usize::from(bg)].clone();
    audit::observe(Ok(p), "gui", "palette", file!(), line!())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_scheme_parses_through_alacritty_colors_and_round_trips() {
        let p = palette("Solarized Darcula", "07").expect("palette");
        
        
        assert_eq!(p.white, "#d2d8d9");
        assert_eq!(p.bright_red, "#f24840");
        assert_eq!(
            (p.foreground.as_str(), p.background.as_str()),
            ("#d2d8d9", "#25292a")
        );
        
        let factor = alacritty_frontend::display::color::DIM_FACTOR;
        let dim_red = format!(
            "#{:02x}{:02x}{:02x}",
            (0xf2 as f32 * factor) as u8,
            (0x48 as f32 * factor) as u8,
            (0x40 as f32 * factor) as u8
        );
        assert_eq!(p.dim_red, dim_red);
        
        let _ = egui_term::TerminalTheme::new(Box::new(p));
    }

    #[test]
    fn every_vendored_scheme_parses() {
        let mut failures = Vec::new();
        for name in names() {
            if let Err(e) = palette(name, "07") {
                failures.push(e);
            }
        }
        assert!(
            failures.is_empty(),
            "{} of 815 failed: {:?}",
            failures.len(),
            &failures[..failures.len().min(5)]
        );
    }

    #[test]
    fn the_attribute_byte_is_windows_console_order() {
        assert_eq!(parse_attribute("07"), Ok((7, 0)));
        
        assert_eq!(parse_attribute("1F"), Ok((15, 4)));
        
        assert_eq!(parse_attribute("4e"), Ok((11, 1)));
        for bad in ["", "7", "007", "zz"] {
            assert!(parse_attribute(bad).is_err(), "{bad:?}");
        }
        let p = palette("", "1F").expect("default palette");
        let d = ColorPalette::default();
        assert_eq!((p.foreground, p.background), (d.bright_white, d.blue));
    }

    #[test]
    fn an_unknown_palette_is_an_error() {
        assert!(palette("No Such Scheme", "07").is_err());
    }

    #[test]
    fn terminal_theme_background_opacity_scales_alpha_only() {
        let p = palette("Solarized Darcula", "07").expect("palette");
        let opaque = egui_term::TerminalTheme::new(Box::new(p));
        let translucent = opaque.clone().with_opacity(0.5);
        
        assert_eq!(opaque.background().a(), 255);
        
        
        let bg = translucent.background();
        assert_eq!(bg.a(), 128);
        assert!(
            bg.r() < opaque.background().r(),
            "red channel darkens when premultiplied"
        );
        
        let fg = translucent.get_color(alacritty_terminal::vte::ansi::Color::Named(
            NamedColor::Foreground,
        ));
        assert_eq!(fg.a(), 255, "foreground must stay opaque");
    }

    #[test]
    fn scheme_search_fuzzy_filters() {
        
        let solar = matching("solar");
        assert!(solar
            .first()
            .is_some_and(|n| n.to_lowercase().starts_with("solar")));
        assert!(solar.contains(&"Solarized Darcula"));
        assert!(matching("no-such-scheme-xyz").is_empty());
        
        assert_eq!(matching("").len(), names().count());
    }
}






use crate::icons;
use crate::settings::FONT_SIZE_RANGE;


macro_rules! actions {
    ($($name:ident),+ $(,)?) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum TerminalAction { $($name),+ }
        impl TerminalAction {
            pub const ALL: &'static [Self] = &[$(Self::$name),+];
        }
    };
}
actions!(
    Copy,
    FontSmaller,
    FontLarger,
    CloseChannel,
    Search,
    Palette,
    Settings,
    TerminalSettings,
    NetworkScanner,
    PreviousPrompt,
    NextPrompt,
    CopyLastOutput,
    HintOpen,
    HintCopy,
    Paste,
    SelectAll,
    ClearScrollback
);

impl TerminalAction {
    
    pub const TOOLBAR: [Self; 5] = [
        Self::Search,
        Self::Copy,
        Self::FontSmaller,
        Self::FontLarger,
        Self::CloseChannel,
    ];

    pub fn catalogue() -> impl Iterator<Item = Self> {
        Self::TOOLBAR.into_iter().chain(
            Self::ALL
                .iter()
                .copied()
                .filter(|a| !Self::TOOLBAR.contains(a)),
        )
    }

    pub fn keys(self) -> &'static str {
        match self {
            Self::Copy => "Ctrl+Shift+C",
            Self::Search => "Ctrl+Shift+F",
            Self::Palette => "Ctrl+K / Ctrl+Shift+P",
            Self::PreviousPrompt => "Ctrl+Shift+Up",
            Self::NextPrompt => "Ctrl+Shift+Down",
            Self::HintOpen => "Ctrl+Shift+U",
            Self::HintCopy => "Ctrl+Shift+O",
            Self::Paste => "Shift+Insert",
            _ => "",
        }
    }

    pub fn icon(self) -> &'static str {
        match self {
            Self::Copy => icons::COPY,
            Self::FontSmaller => icons::MINUS,
            Self::FontLarger => icons::PLUS,
            Self::CloseChannel => icons::XMARK,
            Self::Search => icons::MAGNIFYING_GLASS,
            Self::Palette => icons::TERMINAL,
            Self::Settings => icons::GEAR,
            Self::TerminalSettings => icons::GEAR,
            Self::NetworkScanner => icons::NETWORK,
            Self::PreviousPrompt => icons::ARROW_UP,
            Self::NextPrompt => icons::ARROW_DOWN,
            Self::CopyLastOutput | Self::HintCopy => icons::COPY,
            Self::HintOpen => icons::EXTERNAL,
            Self::ClearScrollback => icons::TRASH,
            Self::Paste => icons::PASTE,
            Self::SelectAll => icons::LIST,
        }
    }

    
    pub fn label(self) -> &'static str {
        match self {
            Self::Copy => "Copy",
            Self::FontSmaller => "Smaller font",
            Self::FontLarger => "Larger font",
            Self::CloseChannel => "Close channel",
            Self::Search => "Search",
            Self::Palette => "Command palette",
            Self::Settings => "Settings",
            Self::TerminalSettings => crate::terminal_settings::PANEL_TITLE,
            Self::NetworkScanner => "Network scanner",
            Self::PreviousPrompt => "Previous prompt",
            Self::NextPrompt => "Next prompt",
            Self::CopyLastOutput => "Copy output of last command",
            Self::HintOpen => "Open link (hints)",
            Self::HintCopy => "Copy link (hints)",
            Self::Paste => "Paste",
            Self::SelectAll => "Select all",
            Self::ClearScrollback => "Clear scrollback",
        }
    }

    
    
    pub fn menu_label(self) -> &'static str {
        match self {
            Self::Copy => "Copy selection",
            other => other.label(),
        }
    }

    pub fn hover(self) -> &'static str {
        match self {
            Self::Copy => "Copy the selected text to the clipboard",
            Self::FontSmaller => "Make this window's font half a point smaller (not saved)",
            Self::FontLarger => "Make this window's font half a point larger (not saved)",
            Self::CloseChannel => {
                "Close this shell channel; the connection and other windows stay open"
            }
            Self::Search => "Search this window's output and scrollback (Ctrl+Shift+F)",
            Self::Palette => "Open command palette (Ctrl+K / Ctrl+Shift+P)",
            Self::Settings => "Open application settings",
            Self::NetworkScanner => "Discover hosts on a network",
            Self::TerminalSettings => {
                "Cursor, history depth and font for this profile; changes are saved at once"
            }
            Self::PreviousPrompt => "Scroll to the previous shell prompt (needs shell integration)",
            Self::NextPrompt => "Scroll to the next shell prompt (needs shell integration)",
            Self::CopyLastOutput => {
                "Copy the output of the last finished command (needs shell integration)"
            }
            Self::HintOpen => {
                "Label the links on screen; type a label to open that link (Ctrl+Shift+U)"
            }
            Self::HintCopy => {
                "Label the links on screen; type a label to copy that link (Ctrl+Shift+O)"
            }
            Self::Paste => "Type the clipboard into the shell (also middle-click and Shift+Insert)",
            Self::SelectAll => "Select the whole output and scrollback",
            Self::ClearScrollback => {
                "Forget this window's scrollback; the visible screen and the shell are untouched"
            }
        }
    }
}


const FONT_STEP: f32 = 0.5;



pub fn zoom(size: f32, larger: bool) -> f32 {
    let step = if larger { FONT_STEP } else { -FONT_STEP };
    let snapped = (size / FONT_STEP).round() * FONT_STEP;
    (snapped + step).clamp(*FONT_SIZE_RANGE.start(), *FONT_SIZE_RANGE.end())
}

#[cfg(test)]
mod tests {
    use super::zoom;

    #[test]
    fn zoom_steps_half_points_and_stays_within_the_settings_range() {
        assert_eq!(zoom(13.0, true), 13.5);
        assert_eq!(zoom(13.0, false), 12.5);
        assert_eq!(
            zoom(13.2, true),
            13.5,
            "off-grid sizes snap to the half-point grid"
        );
        assert_eq!(zoom(32.0, true), 32.0);
        assert_eq!(zoom(8.0, false), 8.0);
        assert_eq!(zoom(31.75, true), 32.0);
    }
}

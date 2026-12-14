
use egui::{Event, Key, Modifiers};



pub fn suffix<'a>(prefix: &str, history: impl Iterator<Item = &'a str>) -> Option<String> {
    if prefix.is_empty()
        || prefix.starts_with(char::is_whitespace)
        || prefix.len() > 4096
        || prefix.chars().any(char::is_control)
    {
        return None;
    }
    let count = prefix.chars().count();
    let folded = prefix.to_lowercase();
    let mut fallback = None;
    for entry in history.take(500) {
        if entry.len() > 4096 || entry.chars().any(char::is_control) {
            continue;
        }
        let Some((end, _)) = entry.char_indices().nth(count) else {
            continue;
        };
        if let Some(suffix) = entry.strip_prefix(prefix) {
            return Some(suffix.to_owned());
        }
        if fallback.is_none() && entry[..end].to_lowercase() == folded {
            fallback = Some(entry[end..].to_owned());
        }
    }
    fallback
}

pub fn first_word(suffix: &str) -> &str {
    let mut word = false;
    for (at, c) in suffix.char_indices() {
        if c.is_whitespace() {
            if word {
                return &suffix[..at];
            }
        } else {
            word = true;
        }
    }
    suffix
}


pub fn accept(events: &[Event]) -> Option<(bool, Modifiers, Key)> {
    let mut edits = events.iter().filter(|e| {
        matches!(
            e,
            Event::Text(_)
                | Event::Paste(_)
                | Event::Cut
                | Event::Ime(_)
                | Event::Key { pressed: true, .. }
        )
    });
    let event = edits.next()?;
    if edits.next().is_some() {
        return None;
    }
    match event {
        Event::Key {
            key: Key::ArrowRight,
            pressed: true,
            repeat: false,
            modifiers,
            ..
        } if modifiers.is_none() => Some((false, *modifiers, Key::ArrowRight)),
        Event::Key {
            key: Key::ArrowRight,
            pressed: true,
            repeat: false,
            modifiers,
            ..
        } if *modifiers == Modifiers::ALT => Some((true, *modifiers, Key::ArrowRight)),
        Event::Key {
            key: Key::F,
            pressed: true,
            repeat: false,
            modifiers,
            ..
        } if (modifiers.ctrl || modifiers.command)
            && !modifiers.alt
            && !modifiers.shift
            && !modifiers.mac_cmd =>
        {
            Some((false, *modifiers, Key::F))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ordering_case_unicode_safety_restore_and_bounds() {
        let history = [
            "GIT newest",
            "git most recent",
            "git older",
            "git hidden\nsecond",
        ];
        let suggest = |p| suffix(p, history.into_iter());
        assert_eq!(suggest("git"), Some(" most recent".into()));
        assert_eq!(
            suffix("git", ["GIT newer", "Git older"].into_iter()),
            Some(" newer".into())
        );
        assert_eq!(
            suffix("CAFÉ", ["café status"].into_iter()),
            Some(" status".into())
        );
        assert_eq!(
            suffix("git", ["git x\ny", "git\rx", "git\x1bx"].into_iter()),
            None
        );
        assert_eq!(suggest(" git"), None);
        assert_eq!(suggest(""), None);
        assert_eq!(suggest("git most recentx"), None);
        assert_eq!(
            suggest("git"),
            Some(" most recent".into()),
            "deleting restores the prefix suggestion"
        );
        assert_eq!(
            suffix(
                "old",
                std::iter::repeat_n("other", 500).chain(["old command"])
            ),
            None
        );
        assert_eq!(first_word(" status --short"), " status");
        assert_eq!(first_word("atus --short"), "atus");
        assert_eq!(first_word(" /tmp/é --flag"), " /tmp/é");
    }
    #[test]
    fn core_history_is_bounded_and_newest_first() {
        let history = crate::core::CommandHistory::detached("history-suggest");
        for i in 0..600 {
            history.record(&format!("echo {i}"));
        }
        assert_eq!(history.with_entries(|e| e.count()), 500);
        assert_eq!(
            history.with_entries(|e| suffix("echo ", e)),
            Some("599".into())
        );
        assert_eq!(history.with_entries(|e| suffix("echo 0", e)), None);
    }
}

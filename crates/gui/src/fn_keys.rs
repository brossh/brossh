















use egui::{Key, Modifiers};
use egui_term::{BindingAction, InputKind, KeyboardBinding, TerminalMode};
use putty_fnkeys::{function_key, FunkyType};

const F_KEYS: [Key; 20] = [
    Key::F1,
    Key::F2,
    Key::F3,
    Key::F4,
    Key::F5,
    Key::F6,
    Key::F7,
    Key::F8,
    Key::F9,
    Key::F10,
    Key::F11,
    Key::F12,
    Key::F13,
    Key::F14,
    Key::F15,
    Key::F16,
    Key::F17,
    Key::F18,
    Key::F19,
    Key::F20,
];


pub fn funky_type(alt_fn: bool, alt_shift_fn: bool) -> FunkyType {
    match (alt_fn, alt_shift_fn) {
        (true, _) => FunkyType::Tilde,
        (false, true) => FunkyType::Xterm,
        (false, false) => FunkyType::Xterm216,
    }
}


pub fn bindings(alt_fn: bool, alt_shift_fn: bool) -> Vec<(KeyboardBinding, BindingAction)> {
    let mode = funky_type(alt_fn, alt_shift_fn);
    let mut out = Vec::with_capacity(F_KEYS.len() * 8);
    for (i, key) in F_KEYS.iter().enumerate() {
        for bits in 0..8u8 {
            let (shift, ctrl, alt) = (bits & 1 != 0, bits & 2 != 0, bits & 4 != 0);
            let mut modifiers = Modifiers::NONE;
            if shift {
                modifiers |= Modifiers::SHIFT;
            }
            if ctrl {
                modifiers |= Modifiers::CTRL;
            }
            if alt {
                modifiers |= Modifiers::ALT;
            }
            let number = u8::try_from(i + 1).unwrap_or(u8::MAX);
            let Some(bytes) = function_key(mode, false, number, shift, ctrl, alt) else {
                continue;
            };
            let binding = KeyboardBinding {
                target: InputKind::KeyCode(*key),
                modifiers,
                terminal_mode_include: TerminalMode::empty(),
                terminal_mode_exclude: TerminalMode::empty(),
            };
            out.push((
                binding,
                BindingAction::Esc(String::from_utf8_lossy(&bytes).into_owned()),
            ));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sent(alt_fn: bool, alt_shift_fn: bool, key: Key, modifiers: Modifiers) -> String {
        bindings(alt_fn, alt_shift_fn)
            .into_iter()
            .find(|(b, _)| b.target == InputKind::KeyCode(key) && b.modifiers == modifiers)
            .map(|(_, a)| match a {
                BindingAction::Esc(s) => s,
                other => panic!("{other:?}"),
            })
            .expect("bound")
    }

    #[test]
    fn alt_shift_fn_makes_shift_f1_f2_the_f11_f12_sequences() {
        assert_eq!(sent(false, true, Key::F1, Modifiers::SHIFT), "\x1b[23~");
        assert_eq!(sent(false, true, Key::F2, Modifiers::SHIFT), "\x1b[24~");
        assert_eq!(sent(false, true, Key::F11, Modifiers::NONE), "\x1b[23~");
        assert_eq!(sent(false, true, Key::F1, Modifiers::NONE), "\x1bOP");
    }

    #[test]
    fn default_is_xterm_with_modifiers_encoded() {
        assert_eq!(sent(false, false, Key::F1, Modifiers::NONE), "\x1bOP");
        assert_eq!(sent(false, false, Key::F1, Modifiers::SHIFT), "\x1b[1;2P");
        assert_eq!(sent(false, false, Key::F1, Modifiers::CTRL), "\x1b[1;5P");
        assert_eq!(sent(false, false, Key::F5, Modifiers::CTRL), "\x1b[15;5~");
        assert_eq!(sent(false, false, Key::F12, Modifiers::NONE), "\x1b[24~");
    }

    #[test]
    fn alt_fn_keys_send_the_tilde_form() {
        assert_eq!(sent(true, false, Key::F1, Modifiers::NONE), "\x1b[11~");
        assert_eq!(sent(true, false, Key::F4, Modifiers::NONE), "\x1b[14~");
        assert_eq!(sent(true, true, Key::F1, Modifiers::SHIFT), "\x1b[23~");
    }

    #[test]
    fn every_key_and_modifier_is_bound_and_replaces_the_widget_default() {
        let table = bindings(false, false);
        assert_eq!(table.len(), 20 * 8);
        let mut view_layout = egui_term::BindingsLayout::default();
        view_layout.add_bindings(table);
        assert_eq!(
            view_layout.get_action(
                InputKind::KeyCode(Key::F1),
                Modifiers::CTRL,
                TerminalMode::empty()
            ),
            BindingAction::Esc("\x1b[1;5P".into())
        );
    }
}

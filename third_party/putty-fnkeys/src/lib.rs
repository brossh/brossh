










use std::os::raw::{c_char, c_int};



#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub enum FunkyType {
    Tilde = 0,
    Linux = 1,
    Xterm = 2,
    Vt400 = 3,
    Vt100P = 4,
    Sco = 5,
    Xterm216 = 6,
}

impl FunkyType {
    pub const ALL: [FunkyType; 7] = [
        FunkyType::Tilde,
        FunkyType::Linux,
        FunkyType::Xterm,
        FunkyType::Vt400,
        FunkyType::Vt100P,
        FunkyType::Sco,
        FunkyType::Xterm216,
    ];
}


#[repr(C)]
struct Terminal {
    funky_type: c_int,
    vt52_mode: bool,
}

extern "C" {
    fn format_function_key(
        buf: *mut c_char,
        term: *mut Terminal,
        key_number: c_int,
        shift: bool,
        ctrl: bool,
        alt: bool,
        consumed_alt: *mut bool,
    ) -> c_int;
}


pub const MAX_KEY: u8 = 20;




pub fn function_key(
    mode: FunkyType,
    vt52_mode: bool,
    key: u8,
    shift: bool,
    ctrl: bool,
    alt: bool,
) -> Option<Vec<u8>> {
    if !(1..=MAX_KEY).contains(&key) {
        return None;
    }
    let mut term = Terminal {
        funky_type: mode as c_int,
        vt52_mode,
    };
    
    let mut buf = [0 as c_char; 64];
    let mut consumed_alt = false;
    
    
    
    let n = unsafe {
        format_function_key(
            buf.as_mut_ptr(),
            &mut term,
            c_int::from(key),
            shift,
            ctrl,
            alt,
            &mut consumed_alt,
        )
    };
    let n = usize::try_from(n).ok()?;
    let mut out = Vec::with_capacity(n + 1);
    if alt && !consumed_alt {
        out.push(0x1b);
    }
    out.extend(buf[..n].iter().map(|&c| c as u8));
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seq(mode: FunkyType, key: u8, shift: bool, ctrl: bool, alt: bool) -> String {
        String::from_utf8(function_key(mode, false, key, shift, ctrl, alt).expect("in range"))
            .expect("ascii")
    }

    #[test]
    fn enum_values_match_the_vendored_putty_h() {
        let block = include_str!(concat!(env!("OUT_DIR"), "/funky.h.txt"));
        let names: Vec<&str> = block
            .lines()
            .map(str::trim)
            .filter(|l| l.starts_with("FUNKY_"))
            .map(|l| l.trim_end_matches(','))
            .collect();
        assert_eq!(
            names,
            [
                "FUNKY_TILDE",
                "FUNKY_LINUX",
                "FUNKY_XTERM",
                "FUNKY_VT400",
                "FUNKY_VT100P",
                "FUNKY_SCO",
                "FUNKY_XTERM_216"
            ]
        );
        for (i, mode) in FunkyType::ALL.iter().enumerate() {
            assert_eq!(*mode as usize, i, "{mode:?}");
        }
    }

    #[test]
    fn shift_adds_ten_outside_sco_and_xterm_216() {
        
        for mode in [FunkyType::Tilde, FunkyType::Xterm, FunkyType::Vt400] {
            assert_eq!(seq(mode, 1, true, false, false), "\x1b[23~", "{mode:?}");
            assert_eq!(seq(mode, 2, true, false, false), "\x1b[24~", "{mode:?}");
            assert_eq!(seq(mode, 11, false, false, false), "\x1b[23~", "{mode:?}");
        }
        assert_eq!(seq(FunkyType::Xterm216, 1, true, false, false), "\x1b[1;2P");
    }

    #[test]
    fn xterm_and_tilde_base_keys() {
        assert_eq!(seq(FunkyType::Xterm, 1, false, false, false), "\x1bOP");
        assert_eq!(seq(FunkyType::Xterm, 4, false, false, false), "\x1bOS");
        assert_eq!(seq(FunkyType::Xterm, 5, false, false, false), "\x1b[15~");
        assert_eq!(seq(FunkyType::Tilde, 1, false, false, false), "\x1b[11~");
        assert_eq!(seq(FunkyType::Linux, 1, false, false, false), "\x1b[[A");
        assert_eq!(seq(FunkyType::Vt100P, 1, false, false, false), "\x1bOP");
        assert_eq!(seq(FunkyType::Sco, 1, false, false, false), "\x1b[M");
    }

    #[test]
    fn xterm_216_encodes_modifiers_and_consumes_alt() {
        assert_eq!(seq(FunkyType::Xterm216, 1, false, true, false), "\x1b[1;5P");
        assert_eq!(
            seq(FunkyType::Xterm216, 5, false, true, false),
            "\x1b[15;5~"
        );
        assert_eq!(
            seq(FunkyType::Xterm216, 1, false, false, true),
            "\x1b[1;3P",
            "Alt consumed: no ESC prefix"
        );
        assert_eq!(
            seq(FunkyType::Xterm, 1, false, false, true),
            "\x1b\x1bOP",
            "Alt not consumed: ESC prefix"
        );
    }

    #[test]
    fn keys_outside_putty_range_are_refused() {
        assert!(function_key(FunkyType::Xterm, false, 0, false, false, false).is_none());
        assert!(function_key(FunkyType::Xterm, false, 21, false, false, false).is_none());
    }
}

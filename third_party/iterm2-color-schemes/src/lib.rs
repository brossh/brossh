



include!(concat!(env!("OUT_DIR"), "/schemes.rs"));


pub fn scheme(name: &str) -> Option<&'static str> {
    SCHEMES
        .binary_search_by(|(n, _)| (*n).cmp(name))
        .ok()
        .map(|i| SCHEMES[i].1)
}

#[cfg(test)]
mod tests {
    #[test]
    fn every_vendored_scheme_is_embedded_and_found_by_name() {
        let files = std::fs::read_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/alacritty"))
            .expect("dir")
            .filter(|e| {
                e.as_ref()
                    .is_ok_and(|e| e.path().extension().is_some_and(|x| x == "toml"))
            })
            .count();
        assert_eq!(super::SCHEMES.len(), files);
        assert_eq!(files, 815);
        let text = super::scheme("Solarized Darcula").expect("by name");
        assert!(text.contains("[colors.primary]"));
        assert!(super::scheme("No Such Scheme").is_none());
    }
}

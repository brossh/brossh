
use sha2::{Digest, Sha256};
use std::{
    io::Write,
    path::{Path, PathBuf},
};

pub fn decode(bytes: &[u8], label: Option<&str>) -> Result<(String, String), String> {
    let (encoding, skip) = if let Some(v) = encoding_rs::Encoding::for_bom(bytes) {
        v
    } else if let Some(label) = label {
        (
            audit::observe(
                encoding_rs::Encoding::for_label(label.as_bytes()).ok_or("Unknown encoding label"),
                "knowledge",
                "decode",
                file!(),
                line!(),
            )?,
            0,
        )
    } else if std::str::from_utf8(bytes).is_ok() {
        (encoding_rs::UTF_8, 0)
    } else {
        let mut detector = chardetng::EncodingDetector::new();
        detector.feed(bytes, true);
        (detector.guess(None, true), 0)
    };
    let (text, errors) = encoding.decode_without_bom_handling(&bytes[skip..]);
    if errors {
        return audit::observe(
            Err(format!(
                "Invalid {} input; original was not altered",
                encoding.name()
            )),
            "knowledge",
            "decode",
            file!(),
            line!(),
        );
    }
    audit::observe(
        Ok((
            text.replace("\r\n", "\n").replace('\r', "\n"),
            encoding.name().into(),
        )),
        "knowledge",
        "decode",
        file!(),
        line!(),
    )
}
#[derive(Default)]
pub struct Report {
    pub imported: usize,
    pub errors: Vec<String>,
}
fn publish(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if path.exists() {
        return if audit::observe(
            audit::observe(
                std::fs::read(path).map_err(|e| e.to_string()),
                "knowledge",
                "publish",
                file!(),
                line!(),
            ),
            "knowledge",
            "publish",
            file!(),
            line!(),
        )? == bytes
        {
            Ok(())
        } else {
            audit::observe(
                Err(format!("Existing file differs: {}", path.display())),
                "knowledge",
                "publish",
                file!(),
                line!(),
            )
        };
    }
    let mut temp = audit::observe(
        audit::observe(
            tempfile::NamedTempFile::new_in(path.parent().unwrap()).map_err(|e| e.to_string()),
            "knowledge",
            "publish",
            file!(),
            line!(),
        ),
        "knowledge",
        "publish",
        file!(),
        line!(),
    )?;
    audit::observe(
        audit::observe(
            temp.write_all(bytes).map_err(|e| e.to_string()),
            "knowledge",
            "publish",
            file!(),
            line!(),
        ),
        "knowledge",
        "publish",
        file!(),
        line!(),
    )?;
    audit::observe(
        audit::observe(
            temp.persist_noclobber(path).map_err(|e| e.to_string()),
            "knowledge",
            "publish",
            file!(),
            line!(),
        ),
        "knowledge",
        "publish",
        file!(),
        line!(),
    )?;
    audit::observe(Ok(()), "knowledge", "publish", file!(), line!())
}
pub fn import_one(root: &Path, source: &Path, encoding: Option<&str>) -> Result<PathBuf, String> {
    let meta = audit::observe(
        audit::observe(
            std::fs::symlink_metadata(source).map_err(|e| e.to_string()),
            "knowledge",
            "import_one",
            file!(),
            line!(),
        ),
        "knowledge",
        "import_one",
        file!(),
        line!(),
    )?;
    if !meta.is_file() || meta.len() > 128 * 1024 * 1024 {
        return audit::observe(
            Err("Expected a regular file up to 128 MiB".into()),
            "knowledge",
            "import_one",
            file!(),
            line!(),
        );
    }
    let bytes = audit::observe(
        audit::observe(
            std::fs::read(source).map_err(|e| e.to_string()),
            "knowledge",
            "import_one",
            file!(),
            line!(),
        ),
        "knowledge",
        "import_one",
        file!(),
        line!(),
    )?;
    let name = audit::observe(
        source
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or("Source filename must be UTF8"),
        "knowledge",
        "import_one",
        file!(),
        line!(),
    )?;
    let digest = format!("{:x}", Sha256::digest(&bytes));
    let source_dir = root.join("sources").join(&digest);
    let source_copy = source_dir.join(name);
    let markdown = root.join("markdown");
    let ext = source
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let declared = if ext == "fb2" && std::str::from_utf8(&bytes).is_err() {
        crate::fb2::declared_encoding(&bytes)
    } else {
        None
    };
    let (decoded, detected) = audit::observe(
        decode(&bytes, encoding.or(declared.as_deref())),
        "knowledge",
        "import_one",
        file!(),
        line!(),
    )?;
    let content = match ext.as_str() {
        "fb2" => audit::observe(
            crate::fb2::convert_fb2(decoded.as_bytes()),
            "knowledge",
            "import_one",
            file!(),
            line!(),
        )?,
        "md" | "txt" => decoded,
        "sh" | "py" | "conf" => {
            let language = match ext.as_str() {
                "sh" => "bash",
                "py" => "python",
                _ => "ini",
            };
            let longest = decoded.split(|c| c != '`').map(str::len).max().unwrap_or(0);
            let fence = "`".repeat(3.max(longest + 1));
            format!(
                "{fence}{language}\n{}{fence}\n",
                if decoded.ends_with('\n') {
                    decoded
                } else {
                    decoded + "\n"
                }
            )
        }
        _ => {
            return audit::observe(
                Err(format!("Unsupported import extension: {ext}")),
                "knowledge",
                "import_one",
                file!(),
                line!(),
            )
        }
    };
    audit::observe(
        audit::observe(
            std::fs::create_dir_all(&source_dir).map_err(|e| e.to_string()),
            "knowledge",
            "import_one",
            file!(),
            line!(),
        ),
        "knowledge",
        "import_one",
        file!(),
        line!(),
    )?;
    audit::observe(
        audit::observe(
            std::fs::create_dir_all(&markdown).map_err(|e| e.to_string()),
            "knowledge",
            "import_one",
            file!(),
            line!(),
        ),
        "knowledge",
        "import_one",
        file!(),
        line!(),
    )?;
    audit::observe(
        publish(&source_copy, &bytes),
        "knowledge",
        "import_one",
        file!(),
        line!(),
    )?;
    let metadata = format!(
        "source_name: {}\nsource_copy: {}\nsource_sha256: {}\nsource_encoding: {}\n",
        serde_json::to_string(name).unwrap(),
        serde_json::to_string(&source_copy.to_string_lossy()).unwrap(),
        serde_json::to_string(&digest).unwrap(),
        serde_json::to_string(&detected).unwrap()
    );
    let content = if let Some(body) = content.strip_prefix("---\n") {
        format!("---\n{metadata}{body}")
    } else {
        format!("---\n{metadata}---\n\n{content}")
    };
    let safe: String = name
        .chars()
        .map(|c| {
            if c.is_alphanumeric() || c == '.' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let target = markdown.join(format!("{safe}-{digest}.md"));
    audit::observe(
        publish(&target, content.as_bytes()),
        "knowledge",
        "import_one",
        file!(),
        line!(),
    )?;
    audit::observe(Ok(target), "knowledge", "import_one", file!(), line!())
}
pub fn batch(root: &Path, source: &Path, encoding: Option<&str>) -> Report {
    let mut report = Report::default();
    let files: Vec<_> = if source.is_dir() {
        walkdir::WalkDir::new(source)
            .follow_links(false)
            .sort_by_file_name()
            .into_iter()
            .filter_map(
                |e| match audit::observe(e, "knowledge", "batch", file!(), line!()) {
                    Ok(e)
                        if e.file_type().is_file()
                            && e.path().extension().is_some_and(|e| {
                                ["fb2", "md", "txt", "sh", "py", "conf"]
                                    .iter()
                                    .any(|x| e.eq_ignore_ascii_case(x))
                            }) =>
                    {
                        Some(e.into_path())
                    }
                    Err(e) => {
                        report.errors.push(e.to_string());
                        None
                    }
                    _ => None,
                },
            )
            .collect()
    } else {
        vec![source.to_owned()]
    };
    for file in files {
        match audit::observe(
            import_one(root, &file, encoding),
            "knowledge",
            "batch",
            file!(),
            line!(),
        ) {
            Ok(_) => report.imported += 1,
            Err(e) => report.errors.push(format!("{}: {e}", file.display())),
        }
    }
    report
}

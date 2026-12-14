use local_autocomplete::{fb2, imports};
const BOOK: &str = r##"<?xml version="1.0"?><FictionBook xmlns="http://www.gribuser.ru/xml/fictionbook/2.0" xmlns:l="http://www.w3.org/1999/xlink"><description><title-info><genre>computers</genre><author><first-name>Ada</first-name><last-name>Admin</last-name></author><book-title>Operations &amp; poetry</book-title><lang>ru</lang><coverpage><image l:href="#cover"/></coverpage></title-info></description><body><section><title><p>Chapter</p></title><subtitle>Sub</subtitle><epigraph><p>Wisdom</p></epigraph><poem><stanza><v>First line</v><v>Second line</v></stanza></poem><p>See <a l:href="#note1">1</a>.</p><image l:href="#diagram"/></section></body><body name="notes"><section id="note1"><p>Footnote text</p></section></body><binary id="diagram" content-type="image/png">YWJj</binary></FictionBook>"##;
#[test]
fn structural_fb2_metadata_notes_media_and_atomic_batch() {
    let md = fb2::convert_fb2(BOOK.as_bytes()).unwrap();
    for text in [
        "title: \"Operations & poetry\"",
        "Ada Admin",
        "computers",
        "lang: \"ru\"",
        "## Chapter",
        "**Sub**",
        "> Wisdom",
        "First line  \nSecond line",
        "]( #note1)",
        "id=\"note1\"",
        "#cover",
        "#diagram",
        "image/png",
    ] {
        let text = if text == "]( #note1)" {
            "](#note1)"
        } else {
            text
        };
        assert!(md.contains(text), "Missing {text} in {md}");
    }
    assert!(fb2::convert_fb2(b"<FictionBook><body><p>broken").is_err());
    assert!(fb2::convert_fb2(b"<!DOCTYPE x><FictionBook/>").is_err());
    let root = tempfile::tempdir().unwrap();
    let src = tempfile::tempdir().unwrap();
    std::fs::write(src.path().join("book.fb2"), BOOK).unwrap();
    std::fs::write(src.path().join("bad.fb2"), "<broken>").unwrap();
    let report = imports::batch(root.path(), src.path(), None);
    assert_eq!(report.imported, 1);
    assert_eq!(report.errors.len(), 1);
    let path = imports::import_one(root.path(), &src.path().join("book.fb2"), None).unwrap();
    let output = std::fs::read_to_string(path).unwrap();
    assert!(output.contains("source_name: \"book.fb2\""));
    assert_eq!(
        std::fs::read_dir(root.path().join("markdown"))
            .unwrap()
            .count(),
        1
    );
}
#[test]
fn notes_detect_encoding_preserve_originals_and_fence_scripts() {
    let root = tempfile::tempdir().unwrap();
    let src = tempfile::tempdir().unwrap();
    let text = "# Настройка сервера\nПароль=секрет\n";
    let (encoded, _, _) = encoding_rs::WINDOWS_1251.encode(text);
    let file = src.path().join("notes.txt");
    std::fs::write(&file, &encoded).unwrap();
    let md = imports::import_one(root.path(), &file, None).unwrap();
    assert!(std::fs::read_to_string(&md).unwrap().contains(text));
    let script = src.path().join("ops.sh");
    std::fs::write(&script, "echo '```'\npassword=local-secret\n").unwrap();
    let md = imports::import_one(root.path(), &script, None).unwrap();
    let output = std::fs::read_to_string(md).unwrap();
    assert!(output.contains("````bash\necho '```'\npassword=local-secret\n````"));
    assert!(output.contains("source_name: \"ops.sh\""));
    assert!(imports::decode(&[0xff], Some("utf-8")).is_err());
}

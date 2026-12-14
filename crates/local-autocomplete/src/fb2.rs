

use quick_xml::events::Event;
const MAX_BOOK_BYTES: u64 = 128 * 1024 * 1024;
fn check_cancelled(cancelled: Option<&std::sync::atomic::AtomicBool>) -> Result<(), String> {
    audit::observe(
        if cancelled.is_some_and(|c| c.load(std::sync::atomic::Ordering::Relaxed)) {
            audit::observe(
                Err("Import cancelled".into()),
                "knowledge",
                "check_cancelled",
                file!(),
                line!(),
            )
        } else {
            Ok(())
        },
        "knowledge",
        "check_cancelled",
        file!(),
        line!(),
    )
}
pub fn convert_fb2(bytes: &[u8]) -> Result<String, String> {
    audit::observe(
        render(bytes, "Без названия").map(|(markdown, _)| markdown),
        "knowledge",
        "convert_fb2",
        file!(),
        line!(),
    )
}



pub(crate) fn decode(bytes: &[u8]) -> Result<String, String> {
    if let Ok(text) = std::str::from_utf8(bytes) {
        return Ok(text.to_owned());
    }
    audit::observe(
        crate::imports::decode(bytes, declared_encoding(bytes).as_deref()).map(|v| v.0),
        "knowledge",
        "decode",
        file!(),
        line!(),
    )
}


pub(crate) fn declared_encoding(bytes: &[u8]) -> Option<String> {
    let head = String::from_utf8_lossy(&bytes[..bytes.len().min(256)]).to_lowercase();
    let rest = &head[audit::observe(
        head.find("<?xml"),
        "knowledge",
        "declared_encoding",
        file!(),
        line!(),
    )?..];
    let rest = &rest[..audit::observe(
        rest.find("?>"),
        "knowledge",
        "declared_encoding",
        file!(),
        line!(),
    )?];
    let rest = audit::observe(
        rest[audit::observe(
            rest.find("encoding"),
            "knowledge",
            "declared_encoding",
            file!(),
            line!(),
        )? + "encoding".len()..]
            .trim_start()
            .strip_prefix('='),
        "knowledge",
        "declared_encoding",
        file!(),
        line!(),
    )?
    .trim_start();
    let quote = audit::observe(
        rest.chars().next().filter(|c| *c == '"' || *c == '\''),
        "knowledge",
        "declared_encoding",
        file!(),
        line!(),
    )?;
    let label = audit::observe(
        rest[1..].split(quote).next(),
        "knowledge",
        "declared_encoding",
        file!(),
        line!(),
    )?
    .trim()
    .replace('_', "-");
    let digits = label.trim_start_matches(|c: char| !c.is_ascii_digit());
    Some(
        if label.starts_with("win") && !label.starts_with("windows") && !digits.is_empty() {
            format!("windows-{digits}")
        } else if label.starts_with("cp-") {
            label.replacen("cp-", "cp", 1)
        } else {
            label
        },
    )
}



fn unescape(raw: &str) -> String {
    if !raw.contains('&') {
        return raw.to_owned();
    }
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(at) = rest.find('&') {
        out.push_str(&rest[..at]);
        let tail = &rest[at + 1..];
        match tail
            .find(';')
            .filter(|end| *end <= 12)
            .and_then(|end| entity(&tail[..end]).map(|text| (end, text)))
        {
            Some((end, text)) => {
                out.push_str(&text);
                rest = &tail[end + 1..];
            }
            None => {
                out.push('&');
                rest = tail;
            }
        }
    }
    out.push_str(rest);
    out
}

fn entity(name: &str) -> Option<String> {
    let code = if let Some(hex) = name.strip_prefix("#x").or_else(|| name.strip_prefix("#X")) {
        u32::from_str_radix(hex, 16).ok()
    } else if let Some(decimal) = name.strip_prefix('#') {
        decimal.parse().ok()
    } else {
        None
    };
    if let Some(code) = code {
        return char::from_u32(code).map(String::from);
    }
    let text = match name {
        "amp" => "&",
        "lt" => "<",
        "gt" => ">",
        "quot" => "\"",
        "apos" => "'",
        "nbsp" => "\u{a0}",
        "shy" => "",
        "mdash" => "—",
        "ndash" => "–",
        "laquo" => "«",
        "raquo" => "»",
        "hellip" => "…",
        "copy" => "©",
        "bdquo" => "„",
        "ldquo" => "“",
        "rdquo" => "”",
        "lsquo" => "‘",
        "rsquo" => "’",
        "middot" => "·",
        "deg" => "°",
        "times" => "×",
        "minus" => "−",
        "sect" => "§",
        "numero" => "№",
        "reg" => "®",
        "trade" => "™",
        _ => return None,
    };
    Some(text.to_owned())
}


#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Plain,
    Line,
    Subtitle,
    Author,
    Date,
    TitlePart,
    Cell(bool),
    Meta(Field),
}

#[derive(Clone, Copy, PartialEq)]
enum Field {
    Title,
    First,
    Middle,
    Last,
    Nick,
    Lang,
    Keywords,
    Genre,
}

struct Para {
    text: String,
    kind: Kind,
}



const SKIPPED: &[&str] = &[
    "binary",
    "myheader",
    "myfooter",
    "stylesheet",
    "document-info",
    "publish-info",
    "custom-info",
    "src-title-info",
    "coverpage",
    "output",
];


const BLOCK: &[&str] = &[
    "fictionbook",
    "description",
    "title-info",
    "body",
    "section",
    "title",
    "p",
    "v",
    "subtitle",
    "text-author",
    "date",
    "stanza",
    "poem",
    "cite",
    "epigraph",
    "table",
    "tr",
    "td",
    "th",
    "annotation",
    "empty-line",
    "book-title",
    "author",
    "first-name",
    "middle-name",
    "last-name",
    "nickname",
    "lang",
    "keywords",
    "genre",
];

#[derive(Default)]
struct Render {
    stack: Vec<String>,
    skip: Option<usize>,
    root: bool,
    bodies: usize,
    sections: usize,
    para: Option<Para>,
    marks: Vec<(String, usize)>,
    links: Vec<(usize, Option<String>)>,
    title_parts: Option<Vec<String>>,
    
    stanzas: Vec<Vec<String>>,
    tables: Vec<Vec<Vec<(String, bool)>>>,
    pending_heading: Option<String>,
    note_prefix: Option<String>,
    in_annotation: bool,
    author: [String; 4],
    book_title: String,
    authors: Vec<String>,
    lang: String,
    keywords: String,
    genres: Vec<String>,
    annotation: String,
    body: String,
}

impl Render {
    fn inside(&self, tag: &str) -> bool {
        self.stack.iter().any(|t| t == tag)
    }
    fn in_title_info(&self) -> bool {
        self.inside("title-info")
    }
    fn in_notes(&self) -> bool {
        self.bodies > 1
    }
    
    fn content(&self) -> bool {
        self.inside("body") || self.in_annotation
    }

    fn start_para(&mut self, kind: Kind) {
        self.flush();
        self.para = Some(Para {
            text: String::new(),
            kind,
        });
    }

    
    fn implicit_para(&mut self) -> bool {
        if self.para.is_some() {
            return true;
        }
        if !self.content() || (!self.tables.is_empty() && !self.inside("td") && !self.inside("th"))
        {
            return false;
        }
        let kind = if self.title_parts.is_some() {
            Kind::TitlePart
        } else if !self.stanzas.is_empty() {
            Kind::Line
        } else {
            Kind::Plain
        };
        self.para = Some(Para {
            text: String::new(),
            kind,
        });
        true
    }

    fn text(&mut self, raw: &str) {
        if self.skip.is_some() {
            return;
        }
        let text = unescape(raw);
        if text.trim().is_empty() && self.para.is_none() {
            return;
        }
        if self.para.is_none() && !self.implicit_para() {
            return;
        }
        let para = self.para.as_mut().unwrap();
        for c in text.chars() {
            if c.is_whitespace() {
                if !para.text.is_empty() && !para.text.ends_with(' ') {
                    para.text.push(' ');
                }
            } else {
                para.text.push(c);
            }
        }
    }

    fn close_mark(&mut self, tag: &str) {
        let Some(at) = self.marks.iter().rposition(|(t, _)| t == tag) else {
            return;
        };
        let (_, start) = self.marks.remove(at);
        let mark = match tag {
            "strong" | "b" => "**",
            "emphasis" | "i" | "em" => "*",
            "code" => "`",
            _ => "~~",
        };
        let Some(para) = self.para.as_mut() else {
            return;
        };
        if matches!(para.kind, Kind::TitlePart | Kind::Meta(_)) {
            return;
        }
        let inner = para.text.split_off(start.min(para.text.len()));
        let trimmed = inner.trim();
        if trimmed.is_empty() {
            para.text.push_str(&inner);
            return;
        }
        let lead = &inner[..inner.len() - inner.trim_start().len()];
        let trail = &inner[inner.trim_end().len()..];
        para.text
            .push_str(&format!("{lead}{mark}{trimmed}{mark}{trail}"));
    }

    fn close_link(&mut self) {
        let Some((start, href)) = self.links.pop() else {
            return;
        };
        let Some(para) = self.para.as_mut() else {
            return;
        };
        let inner = para.text.split_off(start.min(para.text.len()));
        let label = inner.trim();
        match href.filter(|_| {
            !label.is_empty() && matches!(para.kind, Kind::Plain | Kind::Line | Kind::Subtitle)
        }) {
            
            None => para.text.push_str(&inner),
            Some(href) => para.text.push_str(&format!(
                "[{}]({})",
                label.replace(']', "\\]"),
                href.replace(' ', "%20")
            )),
        }
    }

    
    fn flush(&mut self) {
        self.marks.clear();
        self.links.clear();
        let Some(para) = self.para.take() else { return };
        let text = para.text.trim().to_owned();
        match para.kind {
            Kind::Meta(field) => {
                match field {
                    Field::Title => self.book_title = text,
                    Field::First => self.author[0] = text,
                    Field::Middle => self.author[1] = text,
                    Field::Last => self.author[2] = text,
                    Field::Nick => self.author[3] = text,
                    Field::Lang => self.lang = text,
                    Field::Keywords => self.keywords = text,
                    Field::Genre => self.genres.push(text),
                }
                return;
            }
            Kind::TitlePart => {
                if !text.is_empty() {
                    if let Some(parts) = self.title_parts.as_mut() {
                        parts.push(text);
                    }
                }
                return;
            }
            Kind::Cell(head) => {
                if let Some(row) = self.tables.last_mut().and_then(|rows| rows.last_mut()) {
                    row.push((text.replace('|', "\\|"), head));
                }
                return;
            }
            _ => {}
        }
        if text.is_empty() {
            return;
        }
        match para.kind {
            Kind::Line => match self.stanzas.last_mut() {
                Some(lines) => lines.push(escape_block(&text)),
                None => self.emit(escape_block(&text)),
            },
            Kind::Subtitle => self.emit(format!("**{text}**")),
            Kind::Author => self.emit(format!("— {text}")),
            Kind::Date => self.emit(format!("*{text}*")),
            _ => {
                let text = match self.note_prefix.take() {
                    Some(prefix) => format!("{prefix}{text}"),
                    None => escape_block(&text),
                };
                self.emit(text);
            }
        }
    }

    fn emit(&mut self, block: String) {
        if block.trim().is_empty() {
            return;
        }
        if let Some(heading) = self.pending_heading.take() {
            self.write(format!("## {heading}"));
        }
        
        
        if let Some(prefix) = self.note_prefix.take() {
            self.write(prefix.trim().to_owned());
        }
        let depth = self
            .stack
            .iter()
            .filter(|t| matches!(t.as_str(), "cite" | "epigraph"))
            .count();
        let block = if depth == 0 {
            block
        } else {
            let prefix = "> ".repeat(depth);
            block
                .lines()
                .map(|line| format!("{prefix}{line}"))
                .collect::<Vec<_>>()
                .join("\n")
        };
        self.write(block);
    }

    fn write(&mut self, block: String) {
        let out = if self.in_annotation {
            &mut self.annotation
        } else {
            &mut self.body
        };
        out.push_str(&block);
        out.push_str("\n\n");
    }

    fn start(
        &mut self,
        tag: String,
        href: Option<String>,
        name: Option<String>,
        alt: Option<String>,
    ) {
        if self.skip.is_some() {
            self.stack.push(tag);
            return;
        }
        let in_title_info = self.in_title_info();
        let skipped = SKIPPED.contains(&tag.as_str())
            || (in_title_info && matches!(tag.as_str(), "date" | "translator" | "sequence"));
        if skipped {
            self.stack.push(tag);
            self.skip = Some(self.stack.len());
            return;
        }
        let in_cell = self.inside("td") || self.inside("th");
        if BLOCK.contains(&tag.as_str()) && !(tag == "p" && in_cell) {
            self.flush();
        }
        match tag.as_str() {
            "fictionbook" => self.root = true,
            "book-title" if in_title_info => {
                self.para = Some(Para {
                    text: String::new(),
                    kind: Kind::Meta(Field::Title),
                })
            }
            "author" if in_title_info => self.author = Default::default(),
            "first-name" | "middle-name" | "last-name" | "nickname"
                if in_title_info && self.inside("author") =>
            {
                let field = match tag.as_str() {
                    "first-name" => Field::First,
                    "middle-name" => Field::Middle,
                    "last-name" => Field::Last,
                    _ => Field::Nick,
                };
                self.para = Some(Para {
                    text: String::new(),
                    kind: Kind::Meta(field),
                });
            }
            "genre" if in_title_info => {
                self.para = Some(Para {
                    text: String::new(),
                    kind: Kind::Meta(Field::Genre),
                })
            }
            "lang" if in_title_info => {
                self.para = Some(Para {
                    text: String::new(),
                    kind: Kind::Meta(Field::Lang),
                })
            }
            "keywords" if in_title_info => {
                self.para = Some(Para {
                    text: String::new(),
                    kind: Kind::Meta(Field::Keywords),
                })
            }
            "annotation" if in_title_info => self.in_annotation = true,
            "body" => {
                self.bodies += 1;
                self.sections = 0;
                self.pending_heading =
                    self.in_notes()
                        .then(|| match name.as_deref().map(str::trim) {
                            Some("notes") => "Примечания".to_owned(),
                            Some("comments") => "Комментарии".to_owned(),
                            Some(other) if !other.is_empty() => other.to_owned(),
                            _ => "Дополнительные материалы".to_owned(),
                        });
            }
            
            "section" => {
                self.sections += 1;
                if let Some(prefix) = self.note_prefix.take() {
                    self.emit(prefix.trim().to_owned());
                }
            }
            "title" => self.title_parts = Some(Vec::new()),
            
            "p" if in_cell => {
                if let Some(para) = self.para.as_mut() {
                    if !para.text.is_empty() && !para.text.ends_with(' ') {
                        para.text.push(' ');
                    }
                }
            }
            "p" => self.start_para(if self.title_parts.is_some() {
                Kind::TitlePart
            } else {
                Kind::Plain
            }),
            "v" => self.start_para(Kind::Line),
            "subtitle" => self.start_para(Kind::Subtitle),
            "text-author" => self.start_para(Kind::Author),
            "date" => self.start_para(Kind::Date),
            "stanza" => {
                
                if let Some(outer) = self.stanzas.last_mut() {
                    let lines = std::mem::take(outer);
                    if !lines.is_empty() {
                        self.emit(lines.join("  \n"));
                    }
                }
                self.stanzas.push(Vec::new());
            }
            "table" => self.tables.push(Vec::new()),
            "tr" => {
                if let Some(rows) = self.tables.last_mut() {
                    rows.push(Vec::new())
                }
            }
            "td" | "th" => self.start_para(Kind::Cell(tag == "th")),
            "empty-line" => {}
            "br" => {
                if let Some(para) = self.para.as_mut() {
                    if !para.text.ends_with(' ') {
                        para.text.push(' ');
                    }
                }
            }
            "image" => {
                let picture = format!(
                    "[Image: {}; source reference: {}]",
                    alt.as_deref().unwrap_or("image"),
                    href.as_deref().unwrap_or("unspecified")
                );
                match self.para.as_mut() {
                    Some(para) => para.text.push_str(&picture),
                    None => {
                        if self.content() {
                            self.emit(picture)
                        }
                    }
                }
            }
            "a" => {
                if self.implicit_para() {
                    let at = self.para.as_ref().map_or(0, |p| p.text.len());
                    self.links.push((at, href));
                }
            }
            "strong" | "b" | "emphasis" | "i" | "em" | "strikethrough" | "s" | "strike" | "del"
            | "code" if self.implicit_para() => {
                let at = self.para.as_ref().map_or(0, |p| p.text.len());
                self.marks.push((tag.clone(), at));
            }
            _ => {}
        }
        self.stack.push(tag);
    }

    fn end(&mut self, tag: &str) {
        let Some(at) = self.stack.iter().rposition(|t| t == tag) else {
            return;
        };
        
        while self.stack.len() > at {
            
            if self.skip.is_none()
                && matches!(
                    self.stack.last().map(String::as_str),
                    Some("cite" | "epigraph")
                )
            {
                self.flush();
            }
            let closed = self.stack.pop().unwrap();
            if let Some(depth) = self.skip {
                if self.stack.len() < depth {
                    self.skip = None;
                }
                continue;
            }
            self.close(&closed);
        }
    }

    fn close(&mut self, tag: &str) {
        match tag {
            "strong" | "b" | "emphasis" | "i" | "em" | "strikethrough" | "s" | "strike" | "del"
            | "code" => self.close_mark(tag),
            "a" => self.close_link(),
            "p" if self.inside("td") || self.inside("th") => {}
            "p" | "v" | "subtitle" | "text-author" | "date" | "td" | "th" | "book-title"
            | "first-name" | "middle-name" | "last-name" | "nickname" | "lang" | "keywords"
            | "genre" => self.flush(),
            "author" if self.in_title_info() => {
                let [first, middle, last, nick] = std::mem::take(&mut self.author);
                let name = [first, middle, last]
                    .into_iter()
                    .filter(|s| !s.is_empty())
                    .collect::<Vec<_>>()
                    .join(" ");
                let name = if name.is_empty() { nick } else { name };
                if !name.is_empty() && !self.authors.contains(&name) {
                    self.authors.push(name);
                }
            }
            "annotation" if self.in_title_info() => {
                self.flush();
                self.in_annotation = false;
            }
            "title" => {
                self.flush();
                let parts = self.title_parts.take().unwrap_or_default();
                let mut joined = String::new();
                for part in parts {
                    if !joined.is_empty() {
                        joined.push_str(if joined.ends_with(&['.', '!', '?', '…', ':', ';'][..]) {
                            " "
                        } else {
                            ". "
                        });
                    }
                    joined.push_str(&part);
                }
                if joined.is_empty() {
                    return;
                }
                match self.stack.last().map(String::as_str) {
                    Some("section") if self.in_notes() => {
                        self.note_prefix = Some(format!("**{}.** ", joined.trim_end_matches('.')))
                    }
                    Some("section") => self.emit(format!(
                        "{} {joined}",
                        "#".repeat((1 + self.sections).min(6))
                    )),
                    Some("body") if self.in_notes() => self.pending_heading = Some(joined),
                    _ => self.emit(format!("**{joined}**")),
                }
            }
            "stanza" => {
                self.flush();
                if let Some(lines) = self.stanzas.pop() {
                    self.emit(lines.join("  \n"));
                }
            }
            "table" => {
                self.flush();
                if let Some(rows) = self.tables.pop() {
                    if let Some(table) = table_markdown(rows) {
                        self.emit(table);
                    }
                }
            }
            "section" => {
                self.flush();
                if let Some(prefix) = self.note_prefix.take() {
                    self.emit(prefix.trim().to_owned());
                }
                self.sections = self.sections.saturating_sub(1);
            }
            _ if BLOCK.contains(&tag) => self.flush(),
            _ => {}
        }
    }
}



fn table_markdown(rows: Vec<Vec<(String, bool)>>) -> Option<String> {
    let rows: Vec<_> = rows
        .into_iter()
        .filter(|row| row.iter().any(|(cell, _)| !cell.is_empty()))
        .collect();
    let width = audit::observe(
        rows.iter().map(Vec::len).max(),
        "knowledge",
        "table_markdown",
        file!(),
        line!(),
    )?;
    let line = |cells: Vec<String>| format!("| {} |", cells.join(" | "));
    let pad = |row: &[(String, bool)]| {
        (0..width)
            .map(|i| row.get(i).map_or(String::new(), |(cell, _)| cell.clone()))
            .collect::<Vec<_>>()
    };
    let mut out = Vec::new();
    let mut body = rows.as_slice();
    if rows[0].iter().all(|(_, head)| *head) {
        out.push(line(pad(&rows[0])));
        body = &rows[1..];
    } else {
        out.push(line(vec![String::new(); width]));
    }
    out.push(line(vec!["---".to_owned(); width]));
    out.extend(body.iter().map(|row| line(pad(row))));
    Some(out.join("\n"))
}





fn escape_block(text: &str) -> String {
    
    
    let marker = ["#", "|", "```", "~~~", "---", "***", "===", "___", "<"]
        .iter()
        .any(|m| text.starts_with(m))
        || text.bytes().all(|b| b == b'-')
        || text.bytes().all(|b| b == b'=');
    if marker {
        format!("\\{text}")
    } else {
        text.to_owned()
    }
}



pub(crate) fn render(bytes: &[u8], fallback: &str) -> Result<(String, String), String> {
    audit::observe(
        render_with_cancel(bytes, fallback, None),
        "knowledge",
        "render",
        file!(),
        line!(),
    )
}

pub(crate) fn render_with_cancel(
    bytes: &[u8],
    fallback: &str,
    cancelled: Option<&std::sync::atomic::AtomicBool>,
) -> Result<(String, String), String> {
    audit::observe(
        check_cancelled(cancelled),
        "knowledge",
        "render_with_cancel",
        file!(),
        line!(),
    )?;
    if bytes.is_empty() {
        return audit::observe(
            Err("FB2 file is empty".into()),
            "knowledge",
            "render_with_cancel",
            file!(),
            line!(),
        );
    }
    if bytes.len() as u64 > MAX_BOOK_BYTES {
        return audit::observe(
            Err("FB2 file exceeds the 128 MiB per-book limit".into()),
            "knowledge",
            "render_with_cancel",
            file!(),
            line!(),
        );
    }
    let text = audit::observe(
        decode(bytes),
        "knowledge",
        "render_with_cancel",
        file!(),
        line!(),
    )?;
    let mut reader = quick_xml::Reader::from_str(&text);
    reader.config_mut().trim_text(false);
    reader.config_mut().expand_empty_elements = true;
    reader.config_mut().check_end_names = true;
    let mut book = Render::default();
    let mut media = Vec::new();
    let attribute = |e: &quick_xml::events::BytesStart, key: &[u8]| -> Option<String> {
        e.attributes()
            .with_checks(false)
            .flatten()
            .find(|a| a.key.local_name().as_ref().eq_ignore_ascii_case(key))
            
            .map(|a| {
                unescape(&String::from_utf8_lossy(&a.value))
                    .split_whitespace()
                    .collect::<Vec<_>>()
                    .join(" ")
            })
    };
    loop {
        audit::observe(
            check_cancelled(cancelled),
            "knowledge",
            "render_with_cancel",
            file!(),
            line!(),
        )?;
        match audit::observe(
            reader.read_event(),
            "knowledge",
            "render_with_cancel",
            file!(),
            line!(),
        ) {
            Ok(Event::Start(e)) => {
                let tag = String::from_utf8_lossy(e.local_name().as_ref()).to_lowercase();
                let (href, name, alt) = (
                    attribute(&e, b"href"),
                    attribute(&e, b"name"),
                    attribute(&e, b"alt").or_else(|| attribute(&e, b"title")),
                );
                if book.stack.len() >= 256 {
                    return audit::observe(
                        Err("FB2 nesting exceeds 256".into()),
                        "knowledge",
                        "render_with_cancel",
                        file!(),
                        line!(),
                    );
                }
                if tag == "binary" || tag == "image" {
                    media.push(format!("[{} placeholder: id={}; type={}; ref={}; original FB2 retained in source_copy]", tag, attribute(&e, b"id").unwrap_or_default(), attribute(&e, b"content-type").unwrap_or_default(), href.as_deref().unwrap_or("unspecified")));
                }
                if tag == "section" {
                    if let Some(id) = attribute(&e, b"id") {
                        book.flush();
                        book.emit(format!(
                            "<a id=\"{}\"></a>",
                            id.replace('&', "&amp;")
                                .replace('"', "&quot;")
                                .replace('<', "&lt;")
                        ));
                    }
                }
                book.start(tag, href, name, alt);
            }
            Ok(Event::End(e)) => {
                book.end(&String::from_utf8_lossy(e.local_name().as_ref()).to_lowercase())
            }
            Ok(Event::Text(t)) => book.text(&String::from_utf8_lossy(&t)),
            Ok(Event::CData(t)) => book.text(&String::from_utf8_lossy(&t).replace('&', "&amp;")),
            Ok(Event::GeneralRef(t)) => book.text(&format!("&{};", String::from_utf8_lossy(&t))),
            Ok(Event::DocType(_)) => {
                return audit::observe(
                    Err("FB2 DTDs are unsupported".into()),
                    "knowledge",
                    "render_with_cancel",
                    file!(),
                    line!(),
                )
            }
            Ok(Event::Eof) => {
                if !book.stack.is_empty() {
                    return audit::observe(
                        Err("Truncated FB2 XML".into()),
                        "knowledge",
                        "render_with_cancel",
                        file!(),
                        line!(),
                    );
                }
                break;
            }
            Ok(_) => {}
            Err(error) => {
                return audit::observe(
                    Err(format!(
                        "FB2: ошибка XML около байта {}: {error}",
                        reader.buffer_position()
                    )),
                    "knowledge",
                    "render_with_cancel",
                    file!(),
                    line!(),
                )
            }
        }
    }
    book.flush();
    if !book.root {
        return audit::observe(
            Err("Это не FB2: нет элемента FictionBook".into()),
            "knowledge",
            "render_with_cancel",
            file!(),
            line!(),
        );
    }
    if !book.body.chars().any(char::is_alphanumeric) {
        return audit::observe(
            Err("FB2 contains no readable book text".into()),
            "knowledge",
            "render_with_cancel",
            file!(),
            line!(),
        );
    }
    let title = if book.book_title.trim().is_empty() {
        fallback.trim().to_owned()
    } else {
        book.book_title.trim().to_owned()
    };
    let mut out = format!(
        "---\ntitle: {}\nauthor: {}\ngenre: {}\nlang: {}\n---\n\n# {title}\n\n",
        serde_json::to_string(&title).unwrap(),
        serde_json::to_string(&book.authors).unwrap(),
        serde_json::to_string(&book.genres).unwrap(),
        serde_json::to_string(&book.lang).unwrap()
    );
    if !book.authors.is_empty() {
        out.push_str(&format!("**Автор:** {}\n\n", book.authors.join(", ")));
    }
    if !book.lang.is_empty() {
        out.push_str(&format!("**Язык:** {}\n\n", book.lang));
    }
    if !book.keywords.is_empty() {
        out.push_str(&format!("**Ключевые слова:** {}\n\n", book.keywords));
    }
    if !book.annotation.trim().is_empty() {
        out.push_str("## Аннотация\n\n");
        out.push_str(&book.annotation);
    }
    out.push_str(&book.body);
    if !media.is_empty() {
        out.push_str("\n## Source media\n\n");
        out.push_str(&media.join("\n\n"));
    }
    audit::observe(
        Ok((out.trim_end().to_owned() + "\n", title)),
        "knowledge",
        "render_with_cancel",
        file!(),
        line!(),
    )
}

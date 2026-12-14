



#[derive(Clone)]
pub struct Snapshot {
    pub host: String,
    pub cwd: Option<String>,
    pub prefix: String,
    pub commands: Vec<String>,
    pub output: String,
    pub input: Vec<u8>,
    pub credentials: Option<ConnectionCredentials>,
}


#[derive(Clone, serde::Serialize)]
pub struct ConnectionCredentials {
    pub host: String,
    pub server_ip: Option<String>,
    pub port: u16,
    pub username: String,
    pub password: Option<String>,
}



pub(crate) fn readable_output(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut skipping = false;
    for line in text.lines() {
        let binary = line
            .chars()
            .any(|c| c == char::REPLACEMENT_CHARACTER || (c.is_control() && c != '\t'));
        if !binary {
            out.push_str(line);
            out.push('\n');
        } else if !skipping {
            out.push_str("[binary output omitted]\n");
        }
        skipping = binary;
    }
    out
}

use std::net::IpAddr;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scheme {
    Ssh,
    Rdp,
    Vnc,
    Telnet,
    Mosh,
}

#[derive(Default, PartialEq)]
pub struct ParsedConnection {
    pub scheme: Option<Scheme>,
    pub host: Option<String>,
    pub port: Option<u16>,
    pub user: Option<String>,
    pub password: Option<String>,
    pub domain: Option<String>,
    pub key_path: Option<String>,
    pub totp_secret: Option<String>,
    pub jump_host: Option<String>,
    pub forwardings: Vec<String>,
    pub wake_on_lan: Option<String>,
    pub port_knock: Vec<u16>,
    pub confidence: f32,
    pub alias: Option<String>,
}

fn kind(word: &str) -> Option<usize> {
    let word = word.to_lowercase();
    let groups: [&[&str]; 10] = [
        &[
            "ip address",
            "ipv4",
            "ip-адрес",
            "ansible_host",
            "host",
            "palvelin",
            "الخادم",
            "server",
            "address",
            "hostname",
            "ip",
            "адрес",
            "сервер",
            "хост",
            "айпи",
            "adresse",
            "dirección",
            "servidor",
            "serveur",
            "indirizzo",
            "endereço",
            "sunucu",
            "地址",
            "主机",
            "服务器",
            "ホスト",
            "서버",
            "serwer",
            "adres",
            "serveris",
            "adresas",
            "szerver",
            "cím",
            "διακομιστής",
            "διεύθυνση",
            "שרת",
            "כתובת",
            "adresa",
            "เซิร์ฟเวอร์",
            "pelayan",
            "alamat",
            "सर्वर",
            "होस्ट",
            "पता",
            "गंतव्य",
        ],
        &[
            "ssh port",
            "ansible_port",
            "port",
            "portti",
            "المنفذ",
            "порт",
            "puerto",
            "porta",
            "端口",
            "ポート",
            "포트",
            "poort",
            "θύρα",
            "יציאה",
            "portas",
            "พอร์ต",
            "cổng",
            "पोर्ट",
            "द्वार",
        ],
        &[
            "ansible_user",
            "login",
            "الحساب",
            "user",
            "username",
            "логин",
            "пользователь",
            "юзер",
            "usuario",
            "utilisateur",
            "benutzer",
            "utente",
            "usuário",
            "kullanıcı",
            "用户名",
            "用户",
            "ログイン",
            "사용자",
            "użytkownik",
            "користувач",
            "логін",
            "utilizator",
            "χρήστης",
            "משתמש",
            "uživatel",
            "gebruiker",
            "användare",
            "felhasználó",
            "pengguna",
            "bruker",
            "bruger",
            "käyttäjä",
            "lietotājs",
            "ผู้ใช้",
            "उपयोगकर्ता",
            "लॉगिन",
            "खाता",
        ],
        &[
            "root password",
            "password",
            "mot de passe",
            "pass",
            "pwd",
            "المفتاح",
            "пароль",
            "contraseña",
            "passwort",
            "senha",
            "parola",
            "şifre",
            "密码",
            "パスワード",
            "비밀번호",
            "hasło",
            "parolă",
            "κωδικός",
            "סיסמה",
            "heslo",
            "wachtwoord",
            "lösenord",
            "jelszó",
            "kata sandi",
            "passord",
            "adgangskode",
            "salasana",
            "parole",
            "รหัสผ่าน",
            "mật khẩu",
            "पासवर्ड",
            "कुंजी",
        ],
        &["domain", "домен"],
        &["totp", "2fa"],
        &["key", "identity", "identityfile"],
        &["jump", "proxy", "proxyjump"],
        &["mac", "wake", "wake on lan"],
        &["port knock", "knock"],
    ];
    groups
        .iter()
        .position(|words| words.contains(&word.as_str()))
}

fn quoted_span(input: &str) -> Option<(&str, usize)> {
    let opening = input.chars().next()?;
    let closing = match opening {
        '\'' | '"' => opening,
        '“' => '”',
        '«' => '»',
        _ => return None,
    };
    let begin = opening.len_utf8();
    let mut escaped = false;
    for (at, ch) in input[begin..].char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
            continue;
        }
        if ch == closing {
            return Some((&input[begin..begin + at], begin + at + ch.len_utf8()));
        }
    }
    None
}

fn unescape_quoted(input: &str) -> String {
    let mut chars = input.chars().peekable();
    let mut result = String::new();
    while let Some(ch) = chars.next() {
        if ch == '\\' && chars.peek().is_some_and(|next| "\\\"'“”«»".contains(*next)) {
            if let Some(next) = chars.next() {
                result.push(next);
            }
        } else {
            result.push(ch);
        }
    }
    result
}

fn port_number(raw: &str) -> Option<u16> {
    (!raw.is_empty() && raw.bytes().all(|b| b.is_ascii_digit()))
        .then(|| raw.parse().ok())
        .flatten()
        .filter(|p| *p != 0)
}

fn user_like(raw: &str) -> bool {
    !raw.is_empty()
        && raw.len() <= 128
        && raw.chars().any(char::is_alphanumeric)
        && raw
            .chars()
            .all(|c| c.is_alphanumeric() || "._-".contains(c))
}

fn endpoint(raw: &str, explicit: bool) -> Option<(String, Option<u16>)> {
    let (host, port) = if let Some(rest) = raw.strip_prefix('[') {
        let end = rest.find(']')?;
        let host = &rest[..end];
        host.split('%').next()?.parse::<std::net::Ipv6Addr>().ok()?;
        let suffix = &rest[end + 1..];
        (
            host,
            if suffix.is_empty() {
                None
            } else {
                Some(port_number(suffix.strip_prefix(':')?)?)
            },
        )
    } else if raw.parse::<IpAddr>().is_ok() {
        (raw, None)
    } else if let Some((host, port)) = raw.rsplit_once(':') {
        if host.contains(':') {
            return None;
        }
        (host, Some(port_number(port)?))
    } else {
        (raw, None)
    };
    let valid = host.parse::<IpAddr>().is_ok()
        || (host.contains('%')
            && host
                .split('%')
                .next()
                .is_some_and(|h| h.parse::<std::net::Ipv6Addr>().is_ok()))
        || (host.len() <= 253
            && (explicit || host.contains('.'))
            && !host.chars().all(|c| c.is_ascii_digit() || c == '.')
            && host.split('.').all(|s| {
                !s.is_empty()
                    && s.len() <= 63
                    && !s.starts_with('-')
                    && !s.ends_with('-')
                    && s.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
            }));
    valid.then(|| (host.to_owned(), port))
}

fn percent_decode(raw: &str) -> Option<String> {
    let mut bytes = Vec::new();
    let mut iter = raw.bytes();
    while let Some(b) = iter.next() {
        if b == b'%' {
            let a = (iter.next()? as char).to_digit(16)?;
            let b = (iter.next()? as char).to_digit(16)?;
            bytes.push((a * 16 + b) as u8);
        } else {
            bytes.push(b);
        }
    }
    String::from_utf8(bytes)
        .ok()
        .filter(|s| !s.chars().any(char::is_control))
}

fn authority(raw: &str, explicit: bool) -> Option<ParsedConnection> {
    let (scheme, raw) = if let Some((prefix, rest)) = raw.split_once("://") {
        let scheme = if prefix.eq_ignore_ascii_case("ssh") {
            Scheme::Ssh
        } else if prefix.eq_ignore_ascii_case("rdp") {
            Scheme::Rdp
        } else if prefix.eq_ignore_ascii_case("vnc") {
            Scheme::Vnc
        } else if prefix.eq_ignore_ascii_case("telnet") {
            Scheme::Telnet
        } else if prefix.eq_ignore_ascii_case("mosh") {
            Scheme::Mosh
        } else {
            return None;
        };
        (Some(scheme), rest)
    } else {
        (None, raw)
    };

    let (user, password, destination) = if let Some((info, dest)) = raw.rsplit_once('@') {
        let (user, password) = info
            .split_once(':')
            .map_or((info, None), |(u, p)| (u, Some(p.to_owned())));
        let decoded_user = if scheme.is_some() {
            percent_decode(user)?
        } else {
            user.to_owned()
        };
        let password = if scheme.is_some() {
            match password {
                Some(p) => Some(percent_decode(&p)?),
                None => None,
            }
        } else {
            password
        };
        if !user_like(&decoded_user) || password.as_ref().is_some_and(|p| p.is_empty()) {
            return None;
        }
        if scheme.is_none()
            && !explicit
            && password.is_none()
            && !dest.contains(':')
            && dest.parse::<IpAddr>().is_err()
        {
            return None;
        }
        (Some(decoded_user), password, dest)
    } else if scheme.is_some() || explicit {
        (None, None, raw)
    } else {
        return None;
    };
    let destination = if scheme.is_some() {
        destination.split(['/', '?', '#']).next()?
    } else {
        destination
    };

    let destination = if scheme.is_none()
        && user.is_some()
        && !destination.starts_with('[')
        && destination.matches(':').count() == 1
    {
        let (host, suffix) = destination.split_once(':')?;
        if !suffix.is_empty() && !suffix.bytes().all(|c| c.is_ascii_digit()) {
            host
        } else {
            destination
        }
    } else if scheme.is_none() && user.is_some() && destination.starts_with('[') {
        let end = destination.find(']')? + 1;
        match destination[end..].strip_prefix(':') {
            Some(suffix) if !suffix.is_empty() && !suffix.bytes().all(|c| c.is_ascii_digit()) => {
                &destination[..end]
            }
            _ => destination,
        }
    } else {
        destination
    };
    let decoded = if scheme.is_some() {
        percent_decode(destination)?
    } else {
        destination.to_owned()
    };
    let (host, port) = endpoint(&decoded, true)?;
    Some(ParsedConnection {
        scheme,
        host: Some(host),
        port,
        user,
        password,
        confidence: if scheme.is_some() { 1.0 } else { 0.5 },
        ..Default::default()
    })
}

struct Token<'a> {
    _raw: &'a str,
    value: String,
    quoted: bool,
    start: usize,
    end: usize,
}

fn label_suffix(tokens: &[Token<'_>], last: &str) -> bool {
    (0..=2.min(tokens.len())).any(|n| {
        let mut words: Vec<&str> = tokens[tokens.len() - n..]
            .iter()
            .map(|t| t.value.as_str())
            .collect();
        if !last.is_empty() {
            words.push(last);
        }
        kind(&words.join(" ")).is_some()
    })
}

fn lex(line: &str) -> Vec<Token<'_>> {
    let mut tokens = Vec::new();
    let mut at = 0;
    let mut expecting_value = false;
    while let Some(c) = line[at..].chars().next() {
        if c.is_whitespace() || ",;{}()".contains(c) {
            at += c.len_utf8();
            continue;
        }
        if c == '#' {
            break;
        }
        let start = at;
        if matches!(c, '\'' | '"' | '“' | '«') {
            let Some((raw, consumed)) = quoted_span(&line[at..]) else {
                break;
            };
            at += consumed;
            expecting_value = false;
            tokens.push(Token {
                _raw: &line[start..at],
                value: unescape_quoted(raw),
                quoted: true,
                start,
                end: at,
            });
        } else if "=：:".contains(c) && !expecting_value && label_suffix(&tokens, "") {
            expecting_value = true;
            at += c.len_utf8();
            tokens.push(Token {
                _raw: &line[start..at],
                value: c.to_string(),
                quoted: false,
                start,
                end: at,
            });
        } else {
            while let Some(c) = line[at..].chars().next() {
                if c.is_whitespace() || ",;{}()".contains(c) {
                    break;
                }
                at += c.len_utf8();
            }
            let raw = &line[start..at];

            if let Some((label, rest)) = raw.split_once([':', '=', '：']).filter(|(l, _)| {
                !expecting_value
                    && label_suffix(&tokens, l)
                    && !(kind(l) == Some(2) && authority(raw, false).is_some())
            }) {
                expecting_value = true;
                let end = start + label.len();
                tokens.push(Token {
                    _raw: label,
                    value: label.to_owned(),
                    quoted: false,
                    start,
                    end,
                });
                let Some(separator) = raw[label.len()..].chars().next() else {
                    break;
                };
                tokens.push(Token {
                    _raw: &line[end..end + separator.len_utf8()],
                    value: separator.to_string(),
                    quoted: false,
                    start: end,
                    end: end + separator.len_utf8(),
                });

                at = end + separator.len_utf8();
                let _ = rest;
            } else {
                expecting_value = false;
                tokens.push(Token {
                    _raw: raw,
                    value: raw.to_owned(),
                    quoted: false,
                    start,
                    end: at,
                });
            }
        }
    }
    tokens
}

fn merge(result: &mut ParsedConnection, other: ParsedConnection) {
    result.confidence = result.confidence.max(other.confidence);
    if result.domain.is_none() {
        result.domain = other.domain;
    }
    if result.key_path.is_none() {
        result.key_path = other.key_path;
    }
    if result.totp_secret.is_none() {
        result.totp_secret = other.totp_secret;
    }
    if result.jump_host.is_none() {
        result.jump_host = other.jump_host;
    }
    if result.alias.is_none() {
        result.alias = other.alias;
    }
    if result.wake_on_lan.is_none() {
        result.wake_on_lan = other.wake_on_lan;
    }
    result.forwardings.extend(other.forwardings);
    if result.port_knock.is_empty() {
        result.port_knock = other.port_knock;
    }
    if result.scheme.is_none() {
        result.scheme = other.scheme;
    }
    if result.host.is_none() {
        result.host = other.host;
    }
    if result.port.is_none() {
        result.port = other.port;
    }
    if result.user.is_none() {
        result.user = other.user;
    }
    if result.password.is_none() {
        result.password = other.password;
    }
}

fn assign(result: &mut ParsedConnection, role: usize, value: &str) {
    match role {
        0 => {
            let parsed = authority(value, false).or_else(|| {
                endpoint(value, true).map(|(host, port)| ParsedConnection {
                    host: Some(host),
                    port,
                    ..Default::default()
                })
            });
            if let Some(parsed) = parsed {
                merge(result, parsed);
            }
        }
        1 => {
            if result.port.is_none() {
                result.port = port_number(value);
            }
        }
        2 => {
            if result.user.is_none() && user_like(value) {
                result.user = Some(value.to_owned());
            }
        }
        3 if result.password.is_none()
            && !value.is_empty()
            && !value.chars().any(char::is_control) =>
        {
            result.password = Some(value.to_owned());
        }
        4 if result.domain.is_none() => result.domain = Some(value.to_owned()),
        5 if result.totp_secret.is_none() => result.totp_secret = Some(value.to_owned()),
        6 if result.key_path.is_none() => result.key_path = Some(value.to_owned()),
        7 if result.jump_host.is_none() => result.jump_host = Some(value.to_owned()),
        8 if result.wake_on_lan.is_none() => {
            let parts: Vec<_> = value.split([':', '-']).collect();
            if parts.len() == 6
                && parts
                    .iter()
                    .all(|p| p.len() == 2 && p.bytes().all(|b| b.is_ascii_hexdigit()))
            {
                result.wake_on_lan = Some(value.to_owned());
            }
        }
        9 if result.port_knock.is_empty() => {
            if let Some(ports) = value
                .split(',')
                .map(port_number)
                .collect::<Option<Vec<_>>>()
            {
                result.port_knock = ports;
            }
        }
        _ => {}
    }
}

fn label_at(tokens: &[Token<'_>], i: usize) -> Option<(usize, usize)> {
    for count in (1..=3.min(tokens.len() - i)).rev() {
        let label = tokens[i..i + count]
            .iter()
            .map(|t| t.value.as_str())
            .collect::<Vec<_>>()
            .join(" ");
        if let Some(role) = kind(&label) {
            return Some((role, i + count));
        }
    }
    None
}

fn assignment(tokens: &[Token<'_>], i: usize) -> Option<(usize, usize)> {
    let (role, next) = label_at(tokens, i)?;
    if tokens
        .get(next)
        .is_some_and(|t| [":", "=", "：", "—", "-"].contains(&t.value.as_str()))
    {
        Some((role, next + 1))
    } else {
        None
    }
}

fn command(line: &str, port_seen: &mut bool) -> Option<ParsedConnection> {
    let line = line.strip_prefix("$ ").unwrap_or(line);
    let first = line.split_whitespace().next()?;
    if !["ssh", "/usr/bin/ssh"]
        .iter()
        .any(|c| c.eq_ignore_ascii_case(first))
    {
        return None;
    }
    let Some(tokens) = shlex::split(line) else {
        return Some(ParsedConnection::default());
    };
    let mut i = 1;
    let mut result = ParsedConnection::default();
    let mut destination = false;
    while i < tokens.len() {
        let token = &tokens[i];
        if token == "--" {
            i += 1;
            break;
        }
        if !token.starts_with('-') {
            if destination {



                let rest = &tokens[i..];
                if rest
                    .iter()
                    .all(|t| !t.starts_with('-') && !t.contains("://") && !t.contains('@'))
                {
                    if let Some(user) = rest.first() {
                        assign(&mut result, 2, user);
                    }
                    if let Some(pass) = rest.get(1) {
                        assign(&mut result, 3, pass);
                    }
                }
                break;
            }
            let Some(parsed) = authority(token, true) else {
                return Some(ParsedConnection::default());
            };
            merge(&mut result, parsed);
            destination = true;
            i += 1;
            continue;
        }
        let Some(flag) = token.get(..2) else {
            return Some(ParsedConnection::default());
        };
        if [
            "-p", "-l", "-o", "-i", "-I", "-F", "-J", "-L", "-R", "-D", "-S", "-b", "-c", "-m",
            "-E", "-e", "-w", "-W", "-B", "-Q", "-O", "-P",
        ]
        .contains(&flag)
        {
            let arg = if token.len() > 2 {
                &token[2..]
            } else {
                i += 1;
                let Some(arg) = tokens.get(i) else {
                    return Some(ParsedConnection::default());
                };
                arg
            };
            match flag {
                "-p" => {
                    *port_seen = true;
                    assign(&mut result, 1, arg);
                }
                "-l" => assign(&mut result, 2, arg),
                "-o" => {
                    let option = lex(arg);
                    if let Some((role, at)) =
                        assignment(&option, 0).filter(|(r, _)| *r < 3 || *r == 6 || *r == 7)
                    {
                        if let Some(value) = option.get(at) {
                            *port_seen |= role == 1;
                            assign(&mut result, role, &value.value);
                        }
                    } else if let Some((role, at)) =
                        label_at(&option, 0).filter(|(r, _)| *r < 3 || *r == 6 || *r == 7)
                    {
                        if let Some(value) = option.get(at) {
                            *port_seen |= role == 1;
                            assign(&mut result, role, &value.value);
                        }
                    }
                }
                "-i" => assign(&mut result, 6, arg),
                "-J" => assign(&mut result, 7, arg),
                "-L" | "-R" | "-D" => result.forwardings.push(arg.to_owned()),
                _ => {}
            }
        } else if !token[1..]
            .chars()
            .all(|c| "1246ACGKMNTVXYZafgknqstvxy".contains(c))
        {
            return Some(ParsedConnection::default());
        }
        i += 1;
    }
    if !destination {
        if let Some(token) = tokens.get(i) {
            if let Some(parsed) = authority(token, true) {
                merge(&mut result, parsed);
                destination = true;
            }
        }
    }
    Some(if destination {
        result
    } else {
        ParsedConnection::default()
    })
}

fn parse_record(text: &str) -> ParsedConnection {
    if text.len() > 128 * 1024 {
        return ParsedConnection::default();
    }
    let mut result = ParsedConnection::default();
    let config = text.lines().any(|l| {
        let lower = l.trim_start().to_ascii_lowercase();
        lower.starts_with("hostname ") || lower.starts_with("hostname=")
    });
    let mut port_seen = false;
    let mut config_block = false;
    let mut hostname_seen = false;
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some((label, value)) = trimmed.split_once([':', '=']) {
            if kind(label.trim()) == Some(9) {
                assign(&mut result, 9, value.trim());
                result.confidence = result.confidence.max(0.9);
                continue;
            }
        }
        if let Some(query) = trimmed
            .strip_prefix("otpauth://")
            .and_then(|s| s.split_once('?').map(|(_, q)| q))
        {
            for part in query.split('&') {
                if let Some((key, value)) = part.split_once('=') {
                    if key.eq_ignore_ascii_case("secret") {
                        result.totp_secret = percent_decode(value);
                        result.confidence = 1.0;
                    }
                }
            }
            continue;
        }
        if let Some((key, value)) = trimmed
            .split_once(":s:")
            .or_else(|| trimmed.split_once(":i:"))
        {
            let role = match key.to_ascii_lowercase().as_str() {
                "full address" => Some(0),
                "server port" => Some(1),
                "username" => Some(2),
                "domain" => Some(4),
                _ => None,
            };
            if let Some(role) = role {
                result.scheme = Some(Scheme::Rdp);
                result.confidence = 1.0;
                port_seen |= role == 1;
                assign(&mut result, role, value.trim());
                continue;
            }
        }
        if let Some(parsed) = (!trimmed.to_lowercase().starts_with("ssh port:")
            && !trimmed.to_lowercase().starts_with("ssh port="))
        .then(|| command(line.trim(), &mut port_seen))
        .flatten()
        {
            merge(&mut result, parsed);
            continue;
        }
        let tokens = lex(line);
        if tokens.is_empty() {
            continue;
        }

        if tokens[0].value.eq_ignore_ascii_case("host")
            && tokens.len() == 2
            && !line.contains([':', '=', '：'])
            && config
        {
            if config_block && hostname_seen {
                break;
            }
            config_block = true;
            result.alias = Some(tokens[1].value.clone());
            result.confidence = 0.9;
            continue;
        }
        if tokens[0].value.eq_ignore_ascii_case("match")
            || tokens[0].value.eq_ignore_ascii_case("include")
        {
            if config && tokens[0].value.eq_ignore_ascii_case("match") {
                break;
            }
            continue;
        }

        if let Some((role, at)) = label_at(&tokens, 0) {
            if at + 1 == tokens.len()
                && (role != 3 || tokens[at].quoted)
                && !(role == 0 && port_number(&tokens[at].value).is_some())
            {
                port_seen |= role == 1;
                result.confidence = result.confidence.max(0.9);
                assign(&mut result, role, &tokens[at].value);
                hostname_seen |= result.host.is_some();
                continue;
            }
        }
        if tokens.len() >= 2 && tokens.len() <= 3 && !line.contains(['=', ',', ';']) {
            if let Some((host, port)) = endpoint(&tokens[0].value, false).or_else(|| {
                if tokens.len() == 2 && port_number(&tokens[1].value).is_some() {
                    endpoint(&tokens[0].value, true)
                } else {
                    None
                }
            }) {
                let mut candidate = ParsedConnection {
                    host: Some(host),
                    port,
                    confidence: 0.5,
                    ..Default::default()
                };
                if let Some(p) = port_number(&tokens[1].value) {
                    candidate.port = Some(p);
                } else {
                    assign(&mut candidate, 2, &tokens[1].value);
                    if let Some(pass) = tokens.get(2) {
                        assign(&mut candidate, 3, &pass.value);
                    }
                }
                merge(&mut result, candidate);
                continue;
            }
        }
        let mut i = 0;
        let mut previous_assignment_end = None;
        while i < tokens.len() {
            if let Some((role, at)) = assignment(&tokens, i) {
                let start_boundary = i == 0
                    || previous_assignment_end == Some(i)
                    || line[tokens[i - 1].end..tokens[i].start].contains([',', ';'])
                    || authority(&tokens[i - 1].value, false).is_some();
                if let Some(value) = tokens.get(at) {
                    let next = at + 1;
                    let end_boundary =
                        value.quoted || next == tokens.len() || assignment(&tokens, next).is_some();
                    if start_boundary {
                        port_seen |= role == 1;
                        if end_boundary {
                            result.confidence = result.confidence.max(0.9);
                            assign(&mut result, role, &value.value);
                        }
                    }

                    i = at + 1;
                    previous_assignment_end = start_boundary.then_some(i);
                    continue;
                }
                break;
            }
            let token = &tokens[i];
            let raw = token
                .value
                .trim_end_matches(['.', '!', '?'])
                .trim_matches(['<', '>']);
            if let Some(parsed) = authority(raw, false) {
                merge(&mut result, parsed);
            } else if tokens.len() == 1 {
                let bare_endpoint = endpoint(raw, false).or_else(|| {
                    let (host, path) = raw.split_once(':')?;
                    if path.is_empty()
                        || path.starts_with(|c: char| c.is_ascii_digit())
                        || raw.contains("://")
                    {
                        return None;
                    }
                    endpoint(host, false)
                });
                if let Some((host, port)) = bare_endpoint {
                    merge(
                        &mut result,
                        ParsedConnection {
                            host: Some(host),
                            port,
                            ..Default::default()
                        },
                    );
                }
            }
            i += 1;
        }
        hostname_seen |= result.host.is_some();
    }
    if result.host.is_some() && result.port.is_none() && !port_seen {
        result.port = Some(match result.scheme {
            Some(Scheme::Rdp) => 3389,
            Some(Scheme::Vnc) => 5900,
            Some(Scheme::Telnet) => 23,
            Some(Scheme::Mosh) => 60001,
            _ => 22,
        });
    }
    result
}


pub fn parse_candidates(text: &str) -> Vec<ParsedConnection> {
    if text.len() > 128 * 1024 {
        return Vec::new();
    }
    let mut records = Vec::new();
    let mut current = String::new();
    let config = text
        .lines()
        .any(|l| l.trim_start().to_ascii_lowercase().starts_with("hostname "));
    for line in text.lines() {
        let t = line.trim();
        let lower = t.to_ascii_lowercase();
        let new_record = t.is_empty()
            || [
                "ssh://",
                "rdp://",
                "vnc://",
                "telnet://",
                "mosh://",
                "ssh ",
                "$ ssh ",
            ]
            .iter()
            .any(|p| lower.starts_with(p))
            || (config && lower.starts_with("host "));
        if new_record && !current.trim().is_empty() {
            let parsed = parse_record(&current);
            if parsed.host.is_some() || parsed.totp_secret.is_some() {
                records.push(parsed);
            }
            current.clear();
        }
        if !t.is_empty() {
            current.push_str(line);
            current.push('\n');
        }
    }
    if !current.trim().is_empty() {
        let parsed = parse_record(&current);
        if parsed.host.is_some() || parsed.totp_secret.is_some() {
            records.push(parsed);
        }
    }
    records
}


pub fn parse_connection(text: &str) -> ParsedConnection {

    parse_record(text)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn v2_features() {
        for (uri, port) in [
            ("ssh://box", 22),
            ("rdp://box", 3389),
            ("vnc://box", 5900),
            ("telnet://box", 23),
            ("mosh://box", 60001),
        ] {
            check(uri, Some("box"), Some(port), None, None);
            assert_eq!(parse_connection(uri).confidence, 1.0);
        }
        assert_eq!(parse_connection("mosh://box").scheme, Some(Scheme::Mosh));
        check(
            "ssh://alice:p%40ss@[fe80::1%25eth0]:2222",
            Some("fe80::1%eth0"),
            Some(2222),
            Some("alice"),
            Some("p@ss"),
        );
        check(
            "root@10.0.0.5",
            Some("10.0.0.5"),
            Some(22),
            Some("root"),
            None,
        );
        check(
            "10.0.0.5:2222 admin S3cret!",
            Some("10.0.0.5"),
            Some(2222),
            Some("admin"),
            Some("S3cret!"),
        );
        check("host 2222", Some("host"), Some(2222), None, None);
        assert_eq!(parse_connection("host 2222").confidence, 0.5);
        let p = parse_connection(
            "full address:s:desk:3389\nusername:s:alice\ndomain:s:ACME\nserver port:i:3389",
        );
        assert_eq!(
            (
                p.scheme,
                p.host.as_deref(),
                p.port,
                p.user.as_deref(),
                p.domain.as_deref()
            ),
            (
                Some(Scheme::Rdp),
                Some("desk"),
                Some(3389),
                Some("alice"),
                Some("ACME")
            )
        );
        let p = parse_connection("Host prod\n HostName node.example\n User alice\n Port 2222\n ProxyJump jump\n IdentityFile ~/.ssh/id");
        assert_eq!(
            (
                p.alias.as_deref(),
                p.host.as_deref(),
                p.user.as_deref(),
                p.port,
                p.jump_host.as_deref(),
                p.key_path.as_deref()
            ),
            (
                Some("prod"),
                Some("node.example"),
                Some("alice"),
                Some(2222),
                Some("jump"),
                Some("~/.ssh/id")
            )
        );
        let p = parse_connection("ssh -i ~/.ssh/prod.pem -J ops@bastion -L 8080:db:80 -R 2222:localhost:22 -D 1080 ubuntu@10.1.2.3");
        assert_eq!(
            (p.key_path.as_deref(), p.jump_host.as_deref(), p.forwardings),
            (
                Some("~/.ssh/prod.pem"),
                Some("ops@bastion"),
                vec![
                    "8080:db:80".to_owned(),
                    "2222:localhost:22".to_owned(),
                    "1080".to_owned()
                ]
            )
        );
        assert_eq!(
            parse_connection("otpauth://totp/Name?secret=JBSWY3DP&issuer=X")
                .totp_secret
                .as_deref(),
            Some("JBSWY3DP")
        );
        let p = parse_connection("ansible_host: box\nansible_user: bob\nansible_port: 2200\nдомен: ACME\n2fa: SECRET\nkey: ~/.ssh/id\nproxy: jump\nmac: AA:BB:CC:DD:EE:FF");
        assert_eq!(
            (
                p.host.as_deref(),
                p.user.as_deref(),
                p.port,
                p.domain.as_deref(),
                p.totp_secret.as_deref(),
                p.key_path.as_deref(),
                p.jump_host.as_deref(),
                p.wake_on_lan.as_deref()
            ),
            (
                Some("box"),
                Some("bob"),
                Some(2200),
                Some("ACME"),
                Some("SECRET"),
                Some("~/.ssh/id"),
                Some("jump"),
                Some("AA:BB:CC:DD:EE:FF")
            )
        );
        assert!(parse_connection("please change your root password: now")
            .password
            .is_none());
        assert_eq!(
            parse_connection("port knock: 123,456,789").port_knock,
            vec![123, 456, 789]
        );
        assert!(parse_connection("port knock: 123,0,789")
            .port_knock
            .is_empty());
        check(
            "ip address: node.example\nssh port: 2200\nroot password: secret",
            Some("node.example"),
            Some(2200),
            None,
            Some("secret"),
        );
        assert_eq!(
            parse_connection("ssh -o ProxyJump=jump -o IdentityFile=~/.ssh/id box")
                .jump_host
                .as_deref(),
            Some("jump")
        );
        let candidates = parse_candidates("ssh://a:one@one:1\nssh://b:two@two:2");
        assert_eq!(candidates.len(), 2);
        assert_eq!(
            (
                candidates[0].user.as_deref(),
                candidates[0].password.as_deref(),
                candidates[1].user.as_deref(),
                candidates[1].password.as_deref()
            ),
            (Some("a"), Some("one"), Some("b"), Some("two"))
        );
        assert_eq!(
            parse_candidates("Host a\n HostName a.example\nHost b\n HostName b.example").len(),
            2
        );
    }
    #[test]
    fn v2_defaults() {
        check("rdp://desk", Some("desk"), Some(3389), None, None);
    }
    #[test]
    fn remote_desktop_and_telnet_uris() {
        check(
            "rdp://admin@desk.lan:3389",
            Some("desk.lan"),
            Some(3389),
            Some("admin"),
            None,
        );
        check(
            "vnc://desk.lan:5900",
            Some("desk.lan"),
            Some(5900),
            None,
            None,
        );
        check(
            "telnet://router.lan:23",
            Some("router.lan"),
            Some(23),
            None,
            None,
        );
        check("https://example.com", None, None, None, None);
        for (text, scheme) in [
            ("RDP://admin@desk.lan:3389", Some(Scheme::Rdp)),
            ("vnc://desk.lan:5900", Some(Scheme::Vnc)),
            ("telnet://router.lan:23", Some(Scheme::Telnet)),
            ("ssh://desk.lan", Some(Scheme::Ssh)),
            ("desk.lan", None),
            ("https://example.com", None),
            ("rdp:desk.lan", None),
        ] {
            assert_eq!(parse_connection(text).scheme, scheme, "{text}");
        }
    }
    fn check(
        text: &str,
        host: Option<&str>,
        port: Option<u16>,
        user: Option<&str>,
        password: Option<&str>,
    ) {
        let p = parse_connection(text);
        assert_eq!(p.host.as_deref(), host, "host: {text}");
        assert_eq!(p.port, port, "port: {text}");
        assert_eq!(p.user.as_deref(), user, "user: {text}");
        assert!(
            p.password.as_deref() == password,
            "password mismatch in synthetic corpus: {text}"
        );
    }

    #[test]
    fn multilingual_assignments() {
        for (host, port, user, password) in [
            ("Host", "Port", "User", "Password"),
            ("Сервер", "Порт", "Логин", "Пароль"),
            ("Serveur", "Port", "Utilisateur", "Mot de passe"),
            ("Servidor", "Puerto", "Usuario", "Contraseña"),
            ("Adresse", "Port", "Benutzer", "Passwort"),
            ("Endereço", "Porta", "Usuário", "Senha"),
            ("Sunucu", "Port", "Kullanıcı", "Şifre"),
            ("服务器", "端口", "用户名", "密码"),
            ("ホスト", "ポート", "ログイン", "パスワード"),
            ("서버", "포트", "사용자", "비밀번호"),
            ("Serwer", "Port", "Użytkownik", "Hasło"),
            ("Хост", "Порт", "Користувач", "Пароль"),
            ("Server", "Port", "Utilizator", "Parolă"),
            ("Διακομιστής", "Θύρα", "Χρήστης", "Κωδικός"),
            ("שרת", "יציאה", "משתמש", "סיסמה"),
            ("Server", "Port", "Uživatel", "Heslo"),
            ("Server", "Poort", "Gebruiker", "Wachtwoord"),
            ("Server", "Port", "Användare", "Lösenord"),
            ("Szerver", "Port", "Felhasználó", "Jelszó"),
            ("Server", "Port", "Pengguna", "Kata sandi"),
            ("Server", "Port", "Bruker", "Passord"),
            ("Server", "Port", "Bruger", "Adgangskode"),
            ("Palvelin", "Portti", "Käyttäjä", "Salasana"),
            ("Serveris", "Portas", "Lietotājs", "Parole"),
            ("सर्वर", "पोर्ट", "उपयोगकर्ता", "पासवर्ड"),
            ("الخادم", "المنفذ", "الحساب", "المفتاح"),
        ] {
            for separator in [": ", "=", "："] {
                let text = format!("{host}{separator}node.example\n{port}{separator}2202\n{user}{separator}operator\n{password}{separator}S3cret!");
                check(
                    &text,
                    Some("node.example"),
                    Some(2202),
                    Some("operator"),
                    Some("S3cret!"),
                );
            }
        }
    }

    #[test]
    fn authority_and_endpoint_corpus() {
        for (input, host, port, user, pass) in [
            ("node.example:2222", "node.example", 2222, None, None),
            (
                "user:pass@node.example",
                "node.example",
                22,
                Some("user"),
                Some("pass"),
            ),
            ("192.0.2.10", "192.0.2.10", 22, None, None),
            ("node.example:~/data", "node.example", 22, None, None),
            ("node.example:relative/path", "node.example", 22, None, None),
            ("[2001:db8::4]:2200", "2001:db8::4", 2200, None, None),
            ("2001:db8::4:2222", "2001:db8::4:2222", 22, None, None),
            ("::1", "::1", 22, None, None),
            ("ssh://node.example/path", "node.example", 22, None, None),
            (
                "SSH://alice:p@ss@node.example:2223/home/a",
                "node.example",
                2223,
                Some("alice"),
                Some("p@ss"),
            ),
            (
                "ssh://alice:p%20ss@node.example",
                "node.example",
                22,
                Some("alice"),
                Some("p ss"),
            ),
            (
                "alice:pass@node.example:2201",
                "node.example",
                2201,
                Some("alice"),
                Some("pass"),
            ),
            (
                "git@github.com:owner/repo.git",
                "github.com",
                22,
                Some("git"),
                None,
            ),
            ("alice@box:~/data", "box", 22, Some("alice"), None),
            (
                "alice@[2001:db8::9]:/data",
                "2001:db8::9",
                22,
                Some("alice"),
                None,
            ),
            (
                "Connect using ssh://alice@node.example:2202 then continue.",
                "node.example",
                2202,
                Some("alice"),
                None,
            ),
        ] {
            check(input, Some(host), Some(port), user, pass);
        }
    }

    #[test]
    fn records_quotes_comments_and_order() {
        check("HOST: first.example\nhost=second.example\nUser: first\nUSER: later\nPort=2201\nPort=2202\nPassword: first\nPassword: later", Some("first.example"), Some(2201), Some("first"), Some("first"));
        check(
            r#"{"host":"node.example","port":2222,"user":"alice","password":"a\"b\\c"}"#,
            Some("node.example"),
            Some(2222),
            Some("alice"),
            Some("a\"b\\c"),
        );
        check(
            "host=node.example user=alice password='two words' port=2222",
            Some("node.example"),
            Some(2222),
            Some("alice"),
            Some("two words"),
        );
        check(
            "Host: node.example # user: fake\nUser: alice # ignored\nPassword: abc#def # more",
            Some("node.example"),
            Some(22),
            Some("alice"),
            Some("abc#def"),
        );
        check(
            "host: node.example\npassword: 'a # b' # comment",
            Some("node.example"),
            Some(22),
            None,
            Some("a # b"),
        );
        check(
            "password: user:pass@fake.example\nhost: real.example",
            Some("real.example"),
            Some(22),
            None,
            Some("user:pass@fake.example"),
        );
        check(
            "password: 'ssh://fake:pass@fake.example'\nhost: real.example",
            Some("real.example"),
            Some(22),
            None,
            Some("ssh://fake:pass@fake.example"),
        );
        check("password: ~/literal", None, None, None, Some("~/literal"));
        check(
            "password: ~other/literal",
            None,
            None,
            None,
            Some("~other/literal"),
        );
        check("Host alias\n  HostName node.example\n  User alice\n  Port 2222\nHost other\n  HostName other.example\n  Password: ignored", Some("node.example"), Some(2222), Some("alice"), None);
        check(
            "Use these details, host: node.example, user: alice, password: 'two words' for access.",
            Some("node.example"),
            Some(22),
            Some("alice"),
            Some("two words"),
        );
        check(
            "ssh://first@first.example:2222\nhost: later.example\nuser: later",
            Some("first.example"),
            Some(2222),
            Some("first"),
            None,
        );
        check(
            "host: first.example\nuser: first\nssh://later@later.example:2222",
            Some("first.example"),
            Some(2222),
            Some("first"),
            None,
        );
    }

    #[test]
    fn command_options_and_remote_commands() {
        for text in [
            "ssh -p 2202 -l alice node.example",
            "ssh -p2202 -lalice node.example",
            r"ssh -p2202 -l al\ice node.example",
            r#"ssh -i ~/'key name' -oProxyCommand='ssh jump.example -W %h:%p' -p2202 alice@node.example"#,
            "ssh -i ~/.ssh/id -J jump@jump.example -p 2202 alice@node.example",
            "ssh -o 'Port=2202' -o 'User=alice' node.example",
            "ssh -oPort=2202 -oUser=alice node.example",
            "$ ssh -v -p2202 -- alice@node.example",
            "ssh -F ~/config -L 8080:fake.example:80 -p2202 alice@node.example echo ssh://evil@evil.example",
            "ssh -p2202 alice@node.example -p 9999",
            "ssh alice@node.example -p2202",
            "ssh alice@node.example -p2202 echo -p9999",
            "ssh -f -I ~/pkcs11.so -p2202 alice@node.example",
        ] { check(text, Some("node.example"), Some(2202), Some("alice"), None); }
        for text in [
            "ssh -i ~/.ssh/id",
            "ssh -J root@jump.example",
            "ssh -oProxyCommand=whatever",
            "ssh -z fake.example",
            "ssh - ssh://fake@fake.example",
            "ssh -l 'unterminated node.example",
        ] {
            check(text, None, None, None, None);
        }
    }

    #[test]
    fn assignment_boundaries_and_strict_ports() {
        for text in [
            "the password: below",
            "please change password: now",
            "password below",
            "password is",
        ] {
            check(text, None, None, None, None);
        }
        for port in ["0", "65536", "22junk", "22/tcp", "22-ssh", "-22"] {
            check(
                &format!("host: node.example\nport: {port}"),
                Some("node.example"),
                None,
                None,
                None,
            );
            check(
                &format!("ssh -p {port} node.example"),
                Some("node.example"),
                None,
                None,
                None,
            );
        }
        check(
            "ssh://first@first.example:2201 host: second.example user: second",
            Some("first.example"),
            Some(2201),
            Some("first"),
            None,
        );
        check(
            "Connect to <ssh://alice@node.example:2202>.",
            Some("node.example"),
            Some(2202),
            Some("alice"),
            None,
        );
        for secret in [
            "a=b=c",
            "-leading",
            "=leading",
            ":leading",
            "user:pass@fake.example",
            "abc%20def",
            "a\\b",
        ] {
            check(
                &format!("password: {secret}\nhost: node.example"),
                Some("node.example"),
                Some(22),
                None,
                Some(secret),
            );
        }
    }

    #[test]
    fn prose_and_malformed_inputs_abstain() {
        for text in [
            "the password is below",
            "your server is ready",
            "the login is in the attachment",
            "please change your password regularly",
            "Password: is below",
            "Login: see attachment",
            "Host: consult the administrator",
            "Port: 22 later",
            "Visit our site example.com",
            "Contact alice@example.com for your login.",
            "https://user:secret@example.com:22",
            "http://example.com",
            "ftp://example.com",
            "host: https://example.com",
            "host: 999.999.999.999",
            "host: -bad.example",
            "host: bad-.example",
            "host: bad..example",
            "host: a/b",
            "host: ~/box",
            "user: /root/home",
            "user: ..",
            "user: -",
            "user: https://example.com",
            "host: bad%2Eexample",
            "node.example:99999",
            "node.example:22junk",
            "[::1]:22junk",
            "[::1]garbage",
            "2001:db8::bad::2222",
            "ssh://user@node.example:0",
            "password: 'unterminated",
            "# Host: hidden.example",
            "random words",
            "Destination: node.example\nIdentity: alice\nCode: S3cret!",
        ] {
            check(text, None, None, None, None);
        }
        check(
            "node.example\nThank you\nadmin\nS3cret!",
            Some("node.example"),
            Some(22),
            None,
            None,
        );
        check(&"x".repeat(128 * 1024 + 1), None, None, None, None);
    }

    #[test]
    fn bounded_unicode_and_punctuation_do_not_panic() {
        for seed in ["\0", "é", "密码", "'", "\\", "@", ":", "[", "\"", "#", "="] {
            for count in [1, 2, 31, 257, 4096] {
                let _ = parse_connection(&seed.repeat(count));
            }
        }
    }

    #[test]
    fn ssh_command_accepts_trailing_user_and_password() {

        check(
            "ssh 127.0.0.1:2222 tester Bro1272259cc324c666",
            Some("127.0.0.1"),
            Some(2222),
            Some("tester"),
            Some("Bro1272259cc324c666"),
        );
        check(
            "SSH 127.0.0.1:2222 tester Bro1272259cc324c666",
            Some("127.0.0.1"),
            Some(2222),
            Some("tester"),
            Some("Bro1272259cc324c666"),
        );
        check(
            "ssh host.example alice",
            Some("host.example"),
            Some(22),
            Some("alice"),
            None,
        );

        check(
            "ssh node.example ls -la",
            Some("node.example"),
            Some(22),
            None,
            None,
        );
    }
}

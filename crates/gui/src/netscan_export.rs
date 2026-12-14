
use serde::Serialize;
use std::{borrow::Cow, io::Write, net::IpAddr};

#[derive(Clone, Debug, Serialize)]
pub struct ExportShare {
    pub name: String,
    pub comment: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct ExportHost {
    pub ip: IpAddr,
    pub rtt_ms: Option<f64>,
    pub mac: Option<String>,
    pub name: Option<String>,
    pub vendor: Option<String>,
    pub ports: Vec<u16>,
    pub shares: Vec<ExportShare>,

    pub share_error: Option<String>,
}

#[derive(Serialize)]
struct CsvHost<'a> {
    ip: IpAddr,
    rtt_ms: Option<f64>,
    mac: Option<&'a str>,
    name: Option<Cow<'a, str>>,
    vendor: Option<Cow<'a, str>>,
    ports: String,
    shares: String,
    share_error: Option<Cow<'a, str>>,
}

pub fn write_json(writer: impl Write, hosts: &[ExportHost]) -> Result<(), String> {
    serde_json::to_writer_pretty(writer, hosts).map_err(|e| e.to_string())
}

fn spreadsheet_safe(value: &str) -> Cow<'_, str> {
    if value
        .trim_start_matches(char::is_whitespace)
        .starts_with(['=', '+', '-', '@'])
    {
        Cow::Owned(format!("'{value}"))
    } else {
        Cow::Borrowed(value)
    }
}

pub fn write_csv(writer: impl Write, hosts: &[ExportHost]) -> Result<(), String> {
    let mut csv = csv::WriterBuilder::new()
        .has_headers(false)
        .from_writer(writer);
    csv.write_record([
        "ip",
        "rtt_ms",
        "mac",
        "name",
        "vendor",
        "ports",
        "shares",
        "share_error",
    ])
    .map_err(|e| e.to_string())?;
    for host in hosts {
        csv.serialize(CsvHost {
            ip: host.ip,
            rtt_ms: host.rtt_ms,
            mac: host.mac.as_deref(),
            name: host.name.as_deref().map(spreadsheet_safe),
            vendor: host.vendor.as_deref().map(spreadsheet_safe),
            ports: serde_json::to_string(&host.ports).map_err(|e| e.to_string())?,
            shares: serde_json::to_string(&host.shares).map_err(|e| e.to_string())?,
            share_error: host.share_error.as_deref().map(spreadsheet_safe),
        })
        .map_err(|e| e.to_string())?;
    }
    csv.flush().map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exports_all_fields_and_escaped_share_comments() {
        let hosts = vec![ExportHost {
            ip: "192.0.2.1".parse().unwrap(),
            rtt_ms: Some(1.5),
            mac: Some("AB:CD:EF:00:01:02".into()),
            name: Some("nas.local".into()),
            vendor: Some("Vendor, \"Test\"\nLtd".into()),
            ports: vec![22, 445],
            shares: vec![ExportShare {
                name: "Quote\"share".into(),
                comment: "Hi,\nthere".into(),
            }],
            share_error: Some("lookup failed".into()),
        }];
        let mut json = Vec::new();
        write_json(&mut json, &hosts).unwrap();
        let parsed: serde_json::Value = serde_json::from_slice(&json).unwrap();
        assert_eq!(parsed[0]["name"], "nas.local");
        assert_eq!(parsed[0]["vendor"], "Vendor, \"Test\"\nLtd");
        assert_eq!(parsed[0]["ports"], serde_json::json!([22, 445]));
        assert_eq!(parsed[0]["shares"][0]["comment"], "Hi,\nthere");
        assert_eq!(parsed[0]["share_error"], "lookup failed");
        let mut bytes = Vec::new();
        write_csv(&mut bytes, &hosts).unwrap();
        let mut reader = csv::Reader::from_reader(bytes.as_slice());
        let row = reader.records().next().unwrap().unwrap();
        assert_eq!(&row[3], "nas.local");
        assert_eq!(&row[4], "Vendor, \"Test\"\nLtd");
        assert_eq!(
            serde_json::from_str::<Vec<u16>>(&row[5]).unwrap(),
            hosts[0].ports
        );
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&row[6]).unwrap(),
            parsed[0]["shares"]
        );
        assert_eq!(&row[7], "lookup failed");
    }

    #[test]
    fn csv_neutralizes_formulas_after_whitespace_without_changing_json() {
        let hosts = vec![ExportHost {
            ip: "192.0.2.1".parse().unwrap(),
            rtt_ms: None,
            mac: None,
            name: Some(" \t=1+1".into()),
            vendor: Some("+cmd".into()),
            ports: vec![],
            shares: vec![ExportShare {
                name: "=share".into(),
                comment: "+formula".into(),
            }],
            share_error: Some("\t@action".into()),
        }];
        let mut csv = Vec::new();
        write_csv(&mut csv, &hosts).unwrap();
        let mut reader = csv::Reader::from_reader(csv.as_slice());
        let row = reader.records().next().unwrap().unwrap();
        assert_eq!(&row[3], "' \t=1+1");
        assert_eq!(&row[4], "'+cmd");
        assert_eq!(&row[7], "'\t@action");
        assert!(row[6].starts_with('['));
        let mut json = Vec::new();
        write_json(&mut json, &hosts).unwrap();
        let parsed: serde_json::Value = serde_json::from_slice(&json).unwrap();
        assert_eq!(parsed[0]["name"], " \t=1+1");
        assert_eq!(parsed[0]["vendor"], "+cmd");
        assert_eq!(parsed[0]["share_error"], "\t@action");
        assert_eq!(parsed[0]["shares"][0]["name"], "=share");
        assert_eq!(spreadsheet_safe(" -1"), "' -1");
        assert_eq!(spreadsheet_safe(" normal"), " normal");
    }

    #[test]
    fn empty_csv_has_headers_and_write_errors_are_reported() {
        let mut bytes = Vec::new();
        write_csv(&mut bytes, &[]).unwrap();
        assert_eq!(
            String::from_utf8(bytes).unwrap(),
            "ip,rtt_ms,mac,name,vendor,ports,shares,share_error\n"
        );
        struct Broken;
        impl Write for Broken {
            fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
                Err(std::io::Error::other("disk full"))
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        assert!(write_csv(Broken, &[]).unwrap_err().contains("disk full"));
        assert!(write_json(Broken, &[]).unwrap_err().contains("disk full"));
    }
}

use std::sync::mpsc::{self, Receiver};
use std::time::{Duration, Instant};

use crate::theme::Tokens;
use ssh_transport::SshSession;

const COMMAND: &str = r#"export LC_ALL=C
printf '[uptime]\n'; uptime
printf '[load]\n'; if [ -r /proc/loadavg ]; then awk '{print $1, $2, $3}' /proc/loadavg; else uptime | sed 's/.*load averages\{0,1\}: *//; s/,//g'; fi
printf '[mem]\n'; if [ -r /proc/meminfo ]; then awk '/^MemTotal:/ {t=$2} /^MemAvailable:/ {a=$2; found=1} /^MemFree:/ {f=$2} /^Buffers:/ {b=$2} /^Cached:/ {c=$2} /^SwapTotal:/ {s=$2} /^SwapFree:/ {sf=$2} END {if (!found) a=f+b+c; print t, t-a, s, s-sf}' /proc/meminfo; elif command -v free >/dev/null 2>&1; then free -k | awk '/^Mem:/ {t=$2; u=$3} /^Swap:/ {print t,u,$2,$3}'; else vm_stat 2>/dev/null; sysctl hw.memsize 2>/dev/null; swapinfo -k 2>/dev/null; fi
printf '[disk]\n'; df -Pk 2>/dev/null
printf '[process]\n'; if ps -eo pid=,pcpu=,pmem=,args= >/dev/null 2>&1; then ps -eo pid=,pcpu=,pmem=,args= | sort -k2,2nr | head -n 30; elif ps -axo pid=,pcpu=,pmem=,command= >/dev/null 2>&1; then ps -axo pid=,pcpu=,pmem=,command= | sort -k2,2nr | head -n 30; else ps; fi"#;

#[derive(Default)]
pub struct Metrics {
    uptime: Option<String>,
    loadavg: Option<String>,
    memory: Option<(u64, u64)>,
    swap: Option<(u64, u64)>,
    disks: Vec<Disk>,
    processes: Vec<Process>,
    raw: String,
    incomplete: bool,
}
struct Disk {
    mount: String,
    used: String,
    total: String,
    percent: String,
}
struct Process {
    pid: String,
    cpu: String,
    mem: String,
    command: String,
}

pub fn parse_metrics(text: &str) -> Metrics {
    let mut m = Metrics {
        raw: text.to_owned(),
        ..Default::default()
    };
    let mut section = "";
    let mut bad = false;
    for line in text.lines() {
        if line.starts_with('[') && line.ends_with(']') {
            section = line;
            continue;
        }
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let fields: Vec<_> = line.split_whitespace().collect();
        match section {
            "[uptime]" => m.uptime = Some(line.to_owned()),
            "[load]" => {
                if fields.len() >= 3 && fields[..3].iter().all(|s| s.parse::<f64>().is_ok()) {
                    m.loadavg = Some(fields[..3].join(" "));
                } else {
                    bad = true;
                }
            }
            "[mem]" => {
                let values: Vec<_> = fields
                    .iter()
                    .filter_map(|s| s.parse::<u64>().ok())
                    .collect();
                if values.len() == 4 && fields.len() == 4 {
                    m.memory = Some((values[1], values[0]));
                    m.swap = Some((values[3], values[2]));
                } else {
                    bad = true;
                }
            }
            "[disk]" => {
                if line.starts_with("Filesystem") {
                    continue;
                }
                if fields.len() >= 6 {
                    m.disks.push(Disk {
                        total: fields[1].into(),
                        used: fields[2].into(),
                        percent: fields[4].into(),
                        mount: fields[5..].join(" "),
                    });
                } else {
                    bad = true;
                }
            }
            "[process]" => {
                if fields.len() >= 4
                    && fields[0].parse::<u32>().is_ok()
                    && fields[1].parse::<f64>().is_ok()
                    && fields[2].parse::<f64>().is_ok()
                {
                    m.processes.push(Process {
                        pid: fields[0].into(),
                        cpu: fields[1].into(),
                        mem: fields[2].into(),
                        command: fields[3..].join(" "),
                    });
                } else {
                    bad = true;
                }
            }
            _ => bad = true,
        }
    }
    m.incomplete = bad
        || m.uptime.is_none()
        || m.loadavg.is_none()
        || m.memory.is_none()
        || m.disks.is_empty()
        || m.processes.is_empty();
    m
}

pub struct SystemTab {
    pub session_id: u64,
    host: String,
    session: SshSession,
    runtime: tokio::runtime::Handle,
    metrics: Option<Metrics>,
    dirty: bool,
    last: Option<Instant>,
    pending: Option<Receiver<Result<String, String>>>,
    error: Option<String>,
}
impl SystemTab {
    pub fn new(
        session_id: u64,
        host: String,
        session: SshSession,
        runtime: tokio::runtime::Handle,
    ) -> Self {
        Self {
            session_id,
            host,
            session,
            runtime,
            metrics: None,
            dirty: true,
            last: None,
            pending: None,
            error: None,
        }
    }
    pub fn ui(&mut self, ui: &mut egui::Ui) {
        if ui
            .ctx()
            .input(|i| i.viewport().minimized == Some(true) || i.viewport().occluded == Some(true))
        {
            return;
        }
        let t = Tokens::get(ui.ctx());
        if let Some(rx) = &self.pending {
            match rx.try_recv() {
                Ok(result) => {
                    self.pending = None;
                    match audit::observe(result, "gui", "system_monitor", file!(), line!()) {
                        Ok(text) => {
                            self.metrics = Some(parse_metrics(&text));
                            self.error = None;
                        }
                        Err(e) => self.error = Some(e),
                    }
                }
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.pending = None;
                    self.error = Some("Monitor task stopped".into());
                }
                Err(mpsc::TryRecvError::Empty) => {}
            }
        }
        ui.horizontal(|ui| {
            ui.heading(&self.host);
            if ui.add(crate::buttons::Button::icon(crate::icons::ROTATE, "Refresh now")).clicked() {
                self.dirty = true;
            }
        });
        if self.pending.is_none()
            && (self.dirty
                || self
                    .last
                    .is_none_or(|last| last.elapsed() >= Duration::from_secs(2)))
        {
            self.dirty = false;
            self.last = Some(Instant::now());
            let (tx, rx) = mpsc::channel();
            self.pending = Some(rx);
            let session = self.session.clone();
            let ctx = ui.ctx().clone();
            self.runtime.spawn(async move {
                let result = match tokio::time::timeout(
                    Duration::from_secs(20),
                    session.exec(COMMAND),
                )
                .await
                {
                    Ok(Ok(output)) if output.success() => Ok(output.stdout_lossy()),
                    Ok(Ok(output)) => Err(format!(
                        "Remote command failed: {}",
                        String::from_utf8_lossy(&output.stderr)
                    )),
                    Ok(Err(e)) => Err(e.to_string()),
                    Err(_) => Err("Remote monitor timed out".into()),
                };
                let _ = tx.send(result);
                ctx.request_repaint();
            });
        }
        ui.ctx().request_repaint_after(Duration::from_secs(2));
        if let Some(error) = &self.error {
            ui.colored_label(ui.visuals().error_fg_color, error);
        }
        let Some(m) = &self.metrics else {
            ui.label("Loading metrics…");
            return;
        };
        ui.colored_label(
            t.text_dim,
            m.uptime.as_deref().unwrap_or("Uptime unavailable"),
        );
        ui.label(format!(
            "CPU load (1 / 5 / 15 min): {}",
            m.loadavg.as_deref().unwrap_or("unavailable")
        ));
        for (name, value) in [("Memory", m.memory), ("Swap", m.swap)] {
            if let Some((used, total)) = value {
                ui.label(format!("{name}: {used} / {total} KiB"));
            } else {
                ui.label(format!("{name}: unavailable"));
            }
        }
        ui.heading("Disks");
        egui::ScrollArea::vertical()
            .id_salt("system_disks")
            .max_height(140.0)
            .show(ui, |ui| {
                for disk in &m.disks {
                    ui.label(format!(
                        "{}: {} / {} KiB ({})",
                        disk.mount, disk.used, disk.total, disk.percent
                    ));
                }
            });
        ui.heading("Processes");
        egui::ScrollArea::vertical().show(ui, |ui| {
            egui::Grid::new("system_processes")
                .striped(true)
                .show(ui, |ui| {
                    for h in ["PID", "CPU %", "Memory %", "Command"] {
                        ui.strong(h);
                    }
                    ui.end_row();
                    for p in &m.processes {
                        ui.label(&p.pid);
                        ui.label(&p.cpu);
                        ui.label(&p.mem);
                        ui.label(&p.command);
                        ui.end_row();
                    }
                });
            if m.incomplete {
                ui.collapsing("Raw output (some metrics unavailable)", |ui| {
                    ui.monospace(&m.raw);
                });
            }
        });
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_monitor_sections() {
        let metrics = parse_metrics("[uptime]\nup 2 days\n[load]\n0.10 0.20 0.30\n[mem]\n1000 600 200 50\n[disk]\n/dev/a 100 40 60 40% /\n[process]\n42 12.5 3.0 my command\n");
        assert_eq!(metrics.loadavg.as_deref(), Some("0.10 0.20 0.30"));
        assert_eq!(metrics.memory, Some((600, 1000)));
        assert_eq!(metrics.swap, Some((50, 200)));
        assert_eq!(metrics.disks[0].mount, "/");
        assert_eq!(metrics.processes[0].command, "my command");
    }
}


use tracing::{
    field::{Field, Visit},
    Event, Subscriber,
};
use tracing_subscriber::{layer::Context, Layer};
pub struct AuditLayer;
#[derive(Default)]
struct Fields(serde_json::Map<String, serde_json::Value>);
impl Visit for Fields {
    fn record_str(&mut self, field: &Field, value: &str) {
        self.0.insert(field.name().into(), value.into());
    }
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        self.0
            .insert(field.name().into(), format!("{value:?}").into());
    }
}
fn aspect(target: &str) -> &'static str {
    if target.contains("terminal") || target.contains("shell_cwd") {
        "terminal"
    } else if target.contains("sftp") || target.contains("ftp_bridge") {
        "sftp"
    } else if target.contains("ssh_transport") {
        "connection"
    } else if target.contains("keyring") || target.contains("keys_ui") {
        "keys"
    } else if target.contains("profile") || target.contains("bundle") {
        "profile"
    } else if target.contains("vault_core") {
        "vault"
    } else if target.contains("knowledge")
        || target.contains("embedding")
        || target.contains("imports")
    {
        "knowledge"
    } else if target.contains("local_autocomplete")
        || target.contains("local_llm")
        || target.starts_with("kit::")
    {
        "model"
    } else if target.contains("proxy") || target.contains("tunnel") {
        "proxy"
    } else if target.contains("updates") {
        "updates"
    } else if target.contains("control") {
        "control"
    } else if target.contains("mcp") {
        "mcp"
    } else {
        "gui"
    }
}
impl<S: Subscriber> Layer<S> for AuditLayer {
    fn on_event(&self, event: &Event<'_>, _: Context<'_, S>) {
        if !audit::enabled() {
            return;
        }
        let metadata = event.metadata();
        let mut fields = Fields::default();
        event.record(&mut fields);
        let target = fields
            .0
            .get("log.target")
            .and_then(|v| v.as_str())
            .unwrap_or(metadata.target());
        let route = aspect(target);
        let level = match *metadata.level() {
            tracing::Level::ERROR => audit::Level::Error,
            tracing::Level::WARN => audit::Level::Warn,
            tracing::Level::INFO => audit::Level::Info,
            _ => audit::Level::Debug,
        };
        audit::emit(
            level,
            route,
            "tracing_event",
            || audit::json!({"target":target,"file":metadata.file(),"line":metadata.line(),"fields":fields.0}),
        );
    }
}

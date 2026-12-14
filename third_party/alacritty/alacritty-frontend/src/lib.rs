















pub mod config {
    pub mod bell;
    pub mod color;
    pub mod ui_config;
}

pub mod display {
    pub mod bell;
    pub mod color;
}



pub const BELL_CMD_COOLDOWN: std::time::Duration = std::time::Duration::from_millis(100);

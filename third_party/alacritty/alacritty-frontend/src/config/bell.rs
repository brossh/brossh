



use std::time::Duration;

use serde::Serialize;

use alacritty_config_derive::ConfigDeserialize;

use crate::config::ui_config::Program;
use crate::display::color::Rgb;

#[derive(ConfigDeserialize, Serialize, Clone, Debug, PartialEq, Eq)]
pub struct BellConfig {
    
    pub animation: BellAnimation,

    
    pub command: Option<Program>,

    
    pub color: Rgb,

    
    duration: u16,
}

impl Default for BellConfig {
    fn default() -> Self {
        Self {
            color: Rgb::new(255, 255, 255),
            animation: Default::default(),
            command: Default::default(),
            duration: Default::default(),
        }
    }
}

impl BellConfig {
    pub fn duration(&self) -> Duration {
        Duration::from_millis(self.duration as u64)
    }
}



#[derive(ConfigDeserialize, Serialize, Default, Clone, Copy, Debug, PartialEq, Eq)]
pub enum BellAnimation {
    
    Ease,
    
    EaseOut,
    
    EaseOutSine,
    
    EaseOutQuad,
    
    EaseOutCubic,
    
    EaseOutQuart,
    
    EaseOutQuint,
    
    EaseOutExpo,
    
    EaseOutCirc,
    
    #[default]
    Linear,
}

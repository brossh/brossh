use std::{io, str::FromStr};
pub use tokio_serial::{DataBits, FlowControl, Parity, SerialPortInfo, SerialStream, StopBits};
use tokio_serial::SerialPortBuilderExt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    pub baud_rate: u32,
    pub data_bits: DataBits,
    pub parity: Parity,
    pub stop_bits: StopBits,
    pub flow_control: FlowControl,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            baud_rate: 9600,
            data_bits: DataBits::Eight,
            parity: Parity::None,
            stop_bits: StopBits::One,
            flow_control: FlowControl::None,
        }
    }
}

impl FromStr for Config {
    type Err = String;

    fn from_str(input: &str) -> Result<Self, Self::Err> {
        let fields: Vec<_> = input.split(',').map(str::trim).collect();
        let [baud, data, parity, stop, flow] = fields.as_slice() else {
            return Err("expected baud,data-bits,parity,stop-bits,flow-control".into());
        };
        let baud_rate = baud.parse::<u32>().map_err(|_| "invalid baud rate")?;
        if baud_rate == 0 {
            return Err("baud rate must be greater than zero".into());
        }
        let data_bits = match *data {
            "5" => DataBits::Five,
            "6" => DataBits::Six,
            "7" => DataBits::Seven,
            "8" => DataBits::Eight,
            _ => return Err("data bits must be 5, 6, 7 or 8".into()),
        };
        let parity = match parity.to_ascii_lowercase().as_str() {
            "none" | "n" => Parity::None,
            "odd" | "o" => Parity::Odd,
            "even" | "e" => Parity::Even,
            _ => return Err("parity must be none, odd or even".into()),
        };
        let stop_bits = match *stop {
            "1" => StopBits::One,
            "2" => StopBits::Two,
            _ => return Err("stop bits must be 1 or 2".into()),
        };
        let flow_control = match flow.to_ascii_lowercase().as_str() {
            "none" => FlowControl::None,
            "software" => FlowControl::Software,
            "hardware" => FlowControl::Hardware,
            _ => return Err("flow control must be none, software or hardware".into()),
        };
        Ok(Self {
            baud_rate,
            data_bits,
            parity,
            stop_bits,
            flow_control,
        })
    }
}

pub fn available_ports() -> tokio_serial::Result<Vec<SerialPortInfo>> {
    tokio_serial::available_ports()
}

pub fn open(path: &str, config: &Config) -> tokio_serial::Result<SerialStream> {
    tokio_serial::new(path, config.baud_rate)
        .data_bits(config.data_bits)
        .parity(config.parity)
        .stop_bits(config.stop_bits)
        .flow_control(config.flow_control)
        .open_native_async()
}

pub fn invalid_config(message: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_validates_port_configuration() {
        assert_eq!(
            "9600,8,none,1,none".parse::<Config>().unwrap(),
            Config::default()
        );
        let config: Config = "115200,7,even,2,hardware".parse().unwrap();
        assert_eq!(config.baud_rate, 115200);
        assert_eq!(config.data_bits, DataBits::Seven);
        assert_eq!(config.parity, Parity::Even);
        assert_eq!(config.stop_bits, StopBits::Two);
        assert_eq!(config.flow_control, FlowControl::Hardware);
        for invalid in [
            "0,8,none,1,none",
            "9600,9,none,1,none",
            "9600,8,mark,1,none",
            "9600,8,none,3,none",
            "9600,8,none,1,invalid",
            "9600",
        ] {
            assert!(invalid.parse::<Config>().is_err(), "{invalid}");
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn serial_stream_transfers_in_both_directions() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (mut left, mut right) = SerialStream::pair().unwrap();
        left.write_all(b"out").await.unwrap();
        let mut bytes = [0; 3];
        tokio::time::timeout(
            std::time::Duration::from_secs(2),
            right.read_exact(&mut bytes),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(&bytes, b"out");
        right.write_all(b"in!").await.unwrap();
        tokio::time::timeout(
            std::time::Duration::from_secs(2),
            left.read_exact(&mut bytes),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(&bytes, b"in!");
    }
}

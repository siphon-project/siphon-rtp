//! The per-call pcap spool options, resolved from the CLI and the config file.

use std::path::PathBuf;
use std::time::Duration;

use siphon_rtp_proto::CapturePayload;

use crate::config::FileConfig;
use crate::pcap_spool::{layout, SpoolConfig};

/// The command-line half of the pcap spool options (flattened into the daemon's arguments).
#[derive(clap::Args, Clone, Debug, Default, PartialEq, Eq)]
pub struct PcapArgs {
    /// Root of the per-call media pcap spool. Unset, this node does not capture and a capture
    /// request is refused. Config key `pcap_spool_dir`.
    #[arg(long, value_name = "DIR")]
    pub pcap_spool_dir: Option<PathBuf>,
    /// Folder template under the spool, rendered in UTC (`%Y %m %d %H %M %S %j %%`). Default
    /// `%Y-%m-%d/%H`. Config key `pcap_layout`.
    #[arg(long, value_name = "TEMPLATE")]
    pub pcap_layout: Option<String>,
    /// Finished captures older than this many seconds are deleted. Default 604800 (seven days).
    /// Config key `pcap_max_age_secs`.
    #[arg(long, value_name = "SECONDS")]
    pub pcap_max_age_secs: Option<u64>,
    /// The spool is kept under this many bytes, oldest finished captures first. Default 50 GiB.
    /// Config key `pcap_max_total_bytes`.
    #[arg(long, value_name = "BYTES")]
    pub pcap_max_total_bytes: Option<u64>,
    /// Seconds between retention sweeps. Default 300. Config key `pcap_sweep_interval_secs`.
    #[arg(long, value_name = "SECONDS")]
    pub pcap_sweep_interval_secs: Option<u64>,
    /// Packets queued per capture before its writer; past it packets are dropped and counted.
    /// Default 8192. Config key `pcap_buffer_packets`.
    #[arg(long, value_name = "PACKETS")]
    pub pcap_buffer_packets: Option<usize>,
    /// The most audio a capture on this node may keep: `header_only` (default) or `full`. A request
    /// for more is refused, never silently reduced. Config key `pcap_audio_max`.
    #[arg(long, value_name = "header_only|full")]
    pub pcap_audio_max: Option<String>,
}

/// The options once flag and config key are merged (the CLI wins), not yet checked.
pub type PcapSettings = PcapArgs;

impl PcapSettings {
    /// Merge the command line over the config file.
    #[must_use]
    pub fn merged(args: PcapArgs, file: &FileConfig) -> Self {
        Self {
            pcap_spool_dir: args.pcap_spool_dir.or_else(|| file.pcap_spool_dir.clone()),
            pcap_layout: args.pcap_layout.or_else(|| file.pcap_layout.clone()),
            pcap_max_age_secs: args.pcap_max_age_secs.or(file.pcap_max_age_secs),
            pcap_max_total_bytes: args.pcap_max_total_bytes.or(file.pcap_max_total_bytes),
            pcap_sweep_interval_secs: args
                .pcap_sweep_interval_secs
                .or(file.pcap_sweep_interval_secs),
            pcap_buffer_packets: args.pcap_buffer_packets.or(file.pcap_buffer_packets),
            pcap_audio_max: args.pcap_audio_max.or_else(|| file.pcap_audio_max.clone()),
        }
    }

    /// The spool this node captures into, or `None` when `pcap_spool_dir` is not set.
    ///
    /// # Errors
    /// A pcap option is set with no `pcap_spool_dir` (it would do nothing), a number is zero, the
    /// layout is not a valid template, or `pcap_audio_max` is not `header_only` or `full`.
    pub fn spool(&self) -> Result<Option<SpoolConfig>, String> {
        let Some(directory) = self.pcap_spool_dir.clone() else {
            let stray = [
                ("pcap_layout", self.pcap_layout.is_some()),
                ("pcap_max_age_secs", self.pcap_max_age_secs.is_some()),
                ("pcap_max_total_bytes", self.pcap_max_total_bytes.is_some()),
                (
                    "pcap_sweep_interval_secs",
                    self.pcap_sweep_interval_secs.is_some(),
                ),
                ("pcap_buffer_packets", self.pcap_buffer_packets.is_some()),
                ("pcap_audio_max", self.pcap_audio_max.is_some()),
            ];
            return match stray.iter().find(|(_, set)| *set) {
                Some((name, _)) => Err(format!(
                    "{name} is set but pcap_spool_dir is not: the spool has nowhere to be"
                )),
                None => Ok(None),
            };
        };
        let mut config = SpoolConfig::new(directory);
        if let Some(template) = &self.pcap_layout {
            layout::validate(template)
                .map_err(|error| format!("pcap_layout {template:?}: {error}"))?;
            config.layout.clone_from(template);
        }
        if let Some(seconds) = self.pcap_max_age_secs {
            if seconds == 0 {
                return Err("pcap_max_age_secs must be at least 1".to_string());
            }
            config.max_age = Duration::from_secs(seconds);
        }
        if let Some(bytes) = self.pcap_max_total_bytes {
            if bytes == 0 {
                return Err("pcap_max_total_bytes must be at least 1".to_string());
            }
            config.max_total_bytes = bytes;
        }
        if let Some(seconds) = self.pcap_sweep_interval_secs {
            if seconds == 0 {
                return Err("pcap_sweep_interval_secs must be at least 1".to_string());
            }
            config.sweep_interval = Duration::from_secs(seconds);
        }
        if let Some(packets) = self.pcap_buffer_packets {
            if packets == 0 {
                return Err("pcap_buffer_packets must be at least 1".to_string());
            }
            config.buffer_packets = packets;
        }
        if let Some(ceiling) = &self.pcap_audio_max {
            config.audio_max = match ceiling.as_str() {
                "header_only" => CapturePayload::HeaderOnly,
                "full" => CapturePayload::Full,
                other => {
                    return Err(format!(
                        "pcap_audio_max {other:?}: expected header_only or full"
                    ))
                }
            };
        }
        Ok(Some(config))
    }
}

/// Provision `engine` with the spool the options name, creating its root. A node without
/// `pcap_spool_dir` is returned as it is (capture requests are then refused by name).
///
/// # Errors
/// The options are invalid ([`PcapSettings::spool`]) or the spool root cannot be created.
pub(crate) fn apply_pcap_spool<D>(
    engine: crate::Engine<D>,
    settings: &PcapSettings,
) -> Result<crate::Engine<D>, Box<dyn std::error::Error>>
where
    D: siphon_rtp_datapath::Datapath + Clone + Send + 'static,
{
    let Some(spool) = settings.spool()? else {
        tracing::info!(
            target: "siphon_rtp::media",
            "no pcap_spool_dir: this node refuses per-call capture requests"
        );
        return Ok(engine);
    };
    std::fs::create_dir_all(&spool.directory).map_err(|error| {
        format!(
            "pcap_spool_dir {}: cannot create it: {error}",
            spool.directory.display()
        )
    })?;
    tracing::info!(
        target: "siphon_rtp::media",
        directory = %spool.directory.display(),
        layout = %spool.layout,
        max_age_secs = spool.max_age.as_secs(),
        max_total_bytes = spool.max_total_bytes,
        audio_max = ?spool.audio_max,
        "per-call pcap capture is provisioned"
    );
    Ok(engine.with_pcap_spool(spool))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings() -> PcapSettings {
        PcapSettings::default()
    }

    #[test]
    fn nothing_set_means_no_spool() {
        assert_eq!(settings().spool(), Ok(None));
    }

    #[test]
    fn a_directory_alone_takes_every_documented_default() {
        let mut set = settings();
        set.pcap_spool_dir = Some("/spool".into());
        let config = set.spool().expect("valid").expect("a spool");
        assert_eq!(config, SpoolConfig::new("/spool"));
        assert_eq!(config.layout, "%Y-%m-%d/%H");
        assert_eq!(config.max_age, Duration::from_secs(604_800));
        assert_eq!(config.max_total_bytes, 53_687_091_200);
        assert_eq!(config.sweep_interval, Duration::from_secs(300));
        assert_eq!(config.buffer_packets, 8_192);
        assert_eq!(config.audio_max, CapturePayload::HeaderOnly);
    }

    #[test]
    fn every_key_comes_from_the_file_and_the_flag_wins() {
        let file = FileConfig {
            pcap_spool_dir: Some("/from-file".into()),
            pcap_layout: Some("%Y/%j".into()),
            pcap_max_age_secs: Some(60),
            pcap_max_total_bytes: Some(1_000),
            pcap_sweep_interval_secs: Some(5),
            pcap_buffer_packets: Some(64),
            pcap_audio_max: Some("full".into()),
            ..FileConfig::default()
        };
        let from_file = PcapSettings::merged(PcapArgs::default(), &file)
            .spool()
            .expect("valid")
            .expect("a spool");
        assert_eq!(from_file.directory, PathBuf::from("/from-file"));
        assert_eq!(from_file.layout, "%Y/%j");
        assert_eq!(from_file.max_age, Duration::from_secs(60));
        assert_eq!(from_file.max_total_bytes, 1_000);
        assert_eq!(from_file.sweep_interval, Duration::from_secs(5));
        assert_eq!(from_file.buffer_packets, 64);
        assert_eq!(from_file.audio_max, CapturePayload::Full);

        let args = PcapArgs {
            pcap_spool_dir: Some("/from-flag".into()),
            pcap_audio_max: Some("header_only".into()),
            pcap_max_age_secs: Some(120),
            ..PcapArgs::default()
        };
        let merged = PcapSettings::merged(args, &file)
            .spool()
            .expect("valid")
            .expect("a spool");
        assert_eq!(merged.directory, PathBuf::from("/from-flag"));
        assert_eq!(merged.audio_max, CapturePayload::HeaderOnly);
        assert_eq!(merged.max_age, Duration::from_secs(120));
        assert_eq!(
            merged.layout, "%Y/%j",
            "a key the flag left alone stays the file's"
        );
    }

    #[test]
    fn a_pcap_option_without_a_directory_is_refused_by_name() {
        let mut set = settings();
        set.pcap_audio_max = Some("full".into());
        let error = set.spool().expect_err("refused");
        assert!(error.contains("pcap_audio_max"), "{error}");
        assert!(error.contains("pcap_spool_dir"), "{error}");
    }

    #[test]
    fn bad_values_are_refused_by_name() {
        let with = |edit: &dyn Fn(&mut PcapSettings)| {
            let mut set = settings();
            set.pcap_spool_dir = Some("/spool".into());
            edit(&mut set);
            set.spool().expect_err("refused")
        };
        assert!(with(&|set| set.pcap_max_age_secs = Some(0)).contains("pcap_max_age_secs"));
        assert!(with(&|set| set.pcap_max_total_bytes = Some(0)).contains("pcap_max_total_bytes"));
        assert!(with(&|set| set.pcap_sweep_interval_secs = Some(0))
            .contains("pcap_sweep_interval_secs"));
        assert!(with(&|set| set.pcap_buffer_packets = Some(0)).contains("pcap_buffer_packets"));
        assert!(with(&|set| set.pcap_audio_max = Some("some".into())).contains("pcap_audio_max"));
        assert!(with(&|set| set.pcap_layout = Some("%Q".into())).contains("pcap_layout"));
        assert!(with(&|set| set.pcap_layout = Some("../up".into())).contains("pcap_layout"));
    }
}

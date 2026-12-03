//! The operator's data channel settings: the per-leg limits every SCTP association runs under
//! ([`siphon_rtp_dtls::DataChannelLimits`]) and how long an ICE-lite peer may stay silent before its
//! association is declared lost.
//!
//! Each setting has a YAML key, a CLI flag and an environment variable, merged in the order the rest
//! of the daemon uses for a value that has an environment form (the built-in TURN server's): an
//! explicit CLI flag, then the config file, then the environment variable, then the built-in default.
//! A zero or nonsensical value is a fatal start with a message that names the option in all three
//! spellings ([`DataChannelSettingsError`]); it is never clamped and never ignored.
//!
//! | setting | YAML key / CLI flag | environment variable | default |
//! |---|---|---|---|
//! | largest message (RFC 8841 §6.1 `a=max-message-size`) | `data_channel_max_message_size` | `SIPHON_RTP_DATA_CHANNEL_MAX_MESSAGE_SIZE` | 65536 |
//! | sustained messages per second per channel | `data_channel_max_messages_per_second` | `SIPHON_RTP_DATA_CHANNEL_MAX_MESSAGES_PER_SECOND` | 10000 |
//! | burst per channel | `data_channel_burst` | `SIPHON_RTP_DATA_CHANNEL_BURST` | 2000 |
//! | ICE-lite consent expiry, seconds (RFC 7675 §5.1) | `data_channel_liveness_timeout_secs` | `SIPHON_RTP_DATA_CHANNEL_LIVENESS_TIMEOUT_SECS` | 30 |

use siphon_rtp_dtls::{DataChannelLimits, DataChannelLimitsError};

use crate::config::FileConfig;

/// How long an ICE-lite peer may send no valid consent check before its association is lost
/// (RFC 7675 §5.1: a consent that is not refreshed for 30 s has expired).
pub const DEFAULT_LIVENESS_TIMEOUT_SECS: u64 = 30;

/// The shortest liveness timeout accepted. A browser sends a consent check about every 5 s
/// (RFC 7675 §5.1), so anything under two of its intervals would end healthy associations on one
/// lost datagram.
pub const MIN_LIVENESS_TIMEOUT_SECS: u64 = 10;

/// The longest liveness timeout accepted: an hour is already far past any RFC 7675 expiry.
pub const MAX_LIVENESS_TIMEOUT_SECS: u64 = 3600;

/// Environment variable of [`DataChannelOptions::max_message_size`].
pub const MAX_MESSAGE_SIZE_ENV: &str = "SIPHON_RTP_DATA_CHANNEL_MAX_MESSAGE_SIZE";
/// Environment variable of [`DataChannelOptions::max_messages_per_second`].
pub const MAX_MESSAGES_PER_SECOND_ENV: &str = "SIPHON_RTP_DATA_CHANNEL_MAX_MESSAGES_PER_SECOND";
/// Environment variable of [`DataChannelOptions::burst`].
pub const BURST_ENV: &str = "SIPHON_RTP_DATA_CHANNEL_BURST";
/// Environment variable of [`DataChannelOptions::liveness_timeout_secs`].
pub const LIVENESS_TIMEOUT_SECS_ENV: &str = "SIPHON_RTP_DATA_CHANNEL_LIVENESS_TIMEOUT_SECS";

/// The data channel flags, flattened into the engine's CLI. Every one is unset unless given, so the
/// config file and the environment can supply it.
#[derive(clap::Args, Debug, Default, Clone, PartialEq, Eq)]
pub struct DataChannelArgs {
    /// The largest data channel message accepted and advertised as `a=max-message-size` (RFC 8841
    /// §6.1), bytes: 1024 to 16777216, default 65536. A message over it closes its channel with
    /// `too_large`. Environment: `SIPHON_RTP_DATA_CHANNEL_MAX_MESSAGE_SIZE`.
    #[arg(long, value_name = "BYTES")]
    pub data_channel_max_message_size: Option<usize>,

    /// Sustained inbound messages per second one data channel may receive, at least 1, default
    /// 10000. Past it (and the burst) the channel closes with `rate`. Environment:
    /// `SIPHON_RTP_DATA_CHANNEL_MAX_MESSAGES_PER_SECOND`.
    #[arg(long, value_name = "MESSAGES")]
    pub data_channel_max_messages_per_second: Option<u32>,

    /// Messages one data channel may receive back to back before the rate applies, at least 1,
    /// default 2000. Environment: `SIPHON_RTP_DATA_CHANNEL_BURST`.
    #[arg(long, value_name = "MESSAGES")]
    pub data_channel_burst: Option<u32>,

    /// Seconds an ICE-lite data channel peer may send no valid consent check (a Binding request on
    /// its validated pair, RFC 7675 §5.1) before every channel on the association closes with
    /// `association_lost` and the call ends: 10 to 3600, default 30. Environment:
    /// `SIPHON_RTP_DATA_CHANNEL_LIVENESS_TIMEOUT_SECS`.
    #[arg(long, value_name = "SECONDS")]
    pub data_channel_liveness_timeout_secs: Option<u64>,
}

/// The settings as the CLI and the config file left them: still optional, because the environment
/// and the default come after.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DataChannelOptions {
    /// `data_channel_max_message_size`.
    pub max_message_size: Option<usize>,
    /// `data_channel_max_messages_per_second`.
    pub max_messages_per_second: Option<u32>,
    /// `data_channel_burst`.
    pub burst: Option<u32>,
    /// `data_channel_liveness_timeout_secs`.
    pub liveness_timeout_secs: Option<u64>,
}

/// The settings every data channel leg runs under, validated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DataChannelSettings {
    /// What a peer may do to one association (size, rate, burst).
    pub limits: DataChannelLimits,
    /// Seconds without a valid consent check from an ICE-lite peer before its association is lost.
    pub liveness_timeout_secs: u64,
}

impl Default for DataChannelSettings {
    fn default() -> Self {
        Self {
            limits: DataChannelLimits::default(),
            liveness_timeout_secs: DEFAULT_LIVENESS_TIMEOUT_SECS,
        }
    }
}

/// Why the data channel settings are refused at start.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DataChannelSettingsError {
    /// The message size is outside the range an association can run with.
    #[error(
        "invalid data channel message size (--data-channel-max-message-size, \
         data_channel_max_message_size or {MAX_MESSAGE_SIZE_ENV}): {0}"
    )]
    MessageSize(DataChannelLimitsError),
    /// The message rate is zero.
    #[error(
        "invalid data channel message rate (--data-channel-max-messages-per-second, \
         data_channel_max_messages_per_second or {MAX_MESSAGES_PER_SECOND_ENV}): {0}"
    )]
    MessagesPerSecond(DataChannelLimitsError),
    /// The burst is zero.
    #[error(
        "invalid data channel burst (--data-channel-burst, data_channel_burst or {BURST_ENV}): {0}"
    )]
    Burst(DataChannelLimitsError),
    /// The liveness timeout is outside `MIN_LIVENESS_TIMEOUT_SECS..=MAX_LIVENESS_TIMEOUT_SECS`.
    #[error(
        "invalid data channel liveness timeout of {value} s (--data-channel-liveness-timeout-secs, \
         data_channel_liveness_timeout_secs or {LIVENESS_TIMEOUT_SECS_ENV}): it must be between \
         {MIN_LIVENESS_TIMEOUT_SECS} and {MAX_LIVENESS_TIMEOUT_SECS} seconds (a browser sends consent \
         checks about every 5 s, RFC 7675 §5.1)"
    )]
    LivenessTimeout {
        /// The value given.
        value: u64,
    },
    /// An environment variable is set to something that is not a number.
    #[error("environment variable {name} is not a whole number: {value:?}")]
    NotANumber {
        /// The variable.
        name: &'static str,
        /// What it holds.
        value: String,
    },
    /// An environment variable holds a value that is not Unicode.
    #[error("environment variable {name} is not valid Unicode")]
    NotUnicode {
        /// The variable (its value is not printed).
        name: &'static str,
    },
}

impl DataChannelOptions {
    /// Merge the CLI flags over the config file: a flag the operator passed wins, else the file's
    /// value, else unset (the environment and the default come in [`Self::resolve`]).
    #[must_use]
    pub fn merge(args: &DataChannelArgs, file: &FileConfig) -> Self {
        Self {
            max_message_size: args
                .data_channel_max_message_size
                .or(file.data_channel_max_message_size),
            max_messages_per_second: args
                .data_channel_max_messages_per_second
                .or(file.data_channel_max_messages_per_second),
            burst: args.data_channel_burst.or(file.data_channel_burst),
            liveness_timeout_secs: args
                .data_channel_liveness_timeout_secs
                .or(file.data_channel_liveness_timeout_secs),
        }
    }

    /// The settings the daemon runs with: each option as given, else its environment variable, else
    /// the default, then validated.
    ///
    /// # Errors
    /// [`DataChannelSettingsError`] for a zero or out-of-range value, or an environment variable
    /// that is not a number.
    pub fn resolve(&self) -> Result<DataChannelSettings, DataChannelSettingsError> {
        self.resolve_with(|name| match std::env::var(name) {
            Ok(value) => Ok(Some(value)),
            Err(std::env::VarError::NotPresent) => Ok(None),
            Err(std::env::VarError::NotUnicode(_)) => {
                Err(DataChannelSettingsError::NotUnicode { name })
            }
        })
    }

    /// [`Self::resolve`] over an explicit environment, so a test sets no process variable.
    fn resolve_with(
        &self,
        environment: impl Fn(&'static str) -> Result<Option<String>, DataChannelSettingsError>,
    ) -> Result<DataChannelSettings, DataChannelSettingsError> {
        let defaults = DataChannelSettings::default();
        let limits = DataChannelLimits {
            max_message_size: from_environment(
                self.max_message_size,
                MAX_MESSAGE_SIZE_ENV,
                &environment,
            )?
            .unwrap_or(defaults.limits.max_message_size),
            max_messages_per_second: from_environment(
                self.max_messages_per_second,
                MAX_MESSAGES_PER_SECOND_ENV,
                &environment,
            )?
            .unwrap_or(defaults.limits.max_messages_per_second),
            burst: from_environment(self.burst, BURST_ENV, &environment)?
                .unwrap_or(defaults.limits.burst),
        };
        limits.validate().map_err(|error| match error {
            DataChannelLimitsError::MessageSize { .. } => {
                DataChannelSettingsError::MessageSize(error)
            }
            DataChannelLimitsError::MessagesPerSecond => {
                DataChannelSettingsError::MessagesPerSecond(error)
            }
            DataChannelLimitsError::Burst => DataChannelSettingsError::Burst(error),
        })?;
        let liveness_timeout_secs = from_environment(
            self.liveness_timeout_secs,
            LIVENESS_TIMEOUT_SECS_ENV,
            &environment,
        )?
        .unwrap_or(defaults.liveness_timeout_secs);
        if !(MIN_LIVENESS_TIMEOUT_SECS..=MAX_LIVENESS_TIMEOUT_SECS).contains(&liveness_timeout_secs)
        {
            return Err(DataChannelSettingsError::LivenessTimeout {
                value: liveness_timeout_secs,
            });
        }
        Ok(DataChannelSettings {
            limits,
            liveness_timeout_secs,
        })
    }
}

/// `configured` when set, else the number in environment variable `name`, else `None`.
fn from_environment<T: std::str::FromStr>(
    configured: Option<T>,
    name: &'static str,
    environment: &impl Fn(&'static str) -> Result<Option<String>, DataChannelSettingsError>,
) -> Result<Option<T>, DataChannelSettingsError> {
    if configured.is_some() {
        return Ok(configured);
    }
    match environment(name)? {
        None => Ok(None),
        Some(value) => value
            .trim()
            .parse()
            .map(Some)
            .map_err(|_| DataChannelSettingsError::NotANumber { name, value }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn no_environment(_: &'static str) -> Result<Option<String>, DataChannelSettingsError> {
        Ok(None)
    }

    fn environment_of(
        pairs: &'static [(&'static str, &'static str)],
    ) -> impl Fn(&'static str) -> Result<Option<String>, DataChannelSettingsError> {
        move |name| {
            Ok(pairs
                .iter()
                .find(|(key, _)| *key == name)
                .map(|(_, value)| (*value).to_string()))
        }
    }

    #[test]
    fn nothing_set_is_the_default_settings() {
        let settings = DataChannelOptions::default()
            .resolve_with(no_environment)
            .expect("defaults are valid");
        assert_eq!(settings, DataChannelSettings::default());
        assert_eq!(settings.limits.max_message_size, 65_536);
        assert_eq!(settings.liveness_timeout_secs, 30);
    }

    #[test]
    fn a_value_set_is_used_for_each_limit_and_the_timeout() {
        let settings = DataChannelOptions {
            max_message_size: Some(4096),
            max_messages_per_second: Some(50),
            burst: Some(7),
            liveness_timeout_secs: Some(12),
        }
        .resolve_with(no_environment)
        .expect("valid");
        assert_eq!(settings.limits.max_message_size, 4096);
        assert_eq!(settings.limits.max_messages_per_second, 50);
        assert_eq!(settings.limits.burst, 7);
        assert_eq!(settings.liveness_timeout_secs, 12);
    }

    #[test]
    fn the_environment_fills_what_the_flag_and_file_left_and_never_overrides_them() {
        let environment = environment_of(&[
            (MAX_MESSAGE_SIZE_ENV, "8192"),
            (MAX_MESSAGES_PER_SECOND_ENV, "99"),
            (BURST_ENV, "11"),
            (LIVENESS_TIMEOUT_SECS_ENV, "45"),
        ]);
        let from_environment = DataChannelOptions::default()
            .resolve_with(&environment)
            .expect("valid");
        assert_eq!(from_environment.limits.max_message_size, 8192);
        assert_eq!(from_environment.limits.max_messages_per_second, 99);
        assert_eq!(from_environment.limits.burst, 11);
        assert_eq!(from_environment.liveness_timeout_secs, 45);

        let configured = DataChannelOptions {
            max_message_size: Some(2048),
            burst: Some(3),
            ..DataChannelOptions::default()
        }
        .resolve_with(&environment)
        .expect("valid");
        assert_eq!(
            configured.limits.max_message_size, 2048,
            "flag or file wins"
        );
        assert_eq!(configured.limits.burst, 3, "flag or file wins");
        assert_eq!(
            configured.limits.max_messages_per_second, 99,
            "the environment fills the rest"
        );
    }

    #[test]
    fn a_zero_or_out_of_range_value_is_refused_naming_all_three_spellings() {
        let refused = |options: DataChannelOptions| {
            options
                .resolve_with(no_environment)
                .expect_err("must be refused")
                .to_string()
        };
        let size = refused(DataChannelOptions {
            max_message_size: Some(0),
            ..DataChannelOptions::default()
        });
        assert!(
            size.contains("--data-channel-max-message-size")
                && size.contains("data_channel_max_message_size")
                && size.contains(MAX_MESSAGE_SIZE_ENV),
            "{size}"
        );
        let rate = refused(DataChannelOptions {
            max_messages_per_second: Some(0),
            ..DataChannelOptions::default()
        });
        assert!(
            rate.contains("--data-channel-max-messages-per-second")
                && rate.contains(MAX_MESSAGES_PER_SECOND_ENV),
            "{rate}"
        );
        let burst = refused(DataChannelOptions {
            burst: Some(0),
            ..DataChannelOptions::default()
        });
        assert!(
            burst.contains("--data-channel-burst") && burst.contains(BURST_ENV),
            "{burst}"
        );
        for value in [
            0,
            MIN_LIVENESS_TIMEOUT_SECS - 1,
            MAX_LIVENESS_TIMEOUT_SECS + 1,
        ] {
            let timeout = refused(DataChannelOptions {
                liveness_timeout_secs: Some(value),
                ..DataChannelOptions::default()
            });
            assert!(
                timeout.contains("--data-channel-liveness-timeout-secs")
                    && timeout.contains(LIVENESS_TIMEOUT_SECS_ENV)
                    && timeout.contains(&format!("{value} s")),
                "{timeout}"
            );
        }
        let too_big = refused(DataChannelOptions {
            max_message_size: Some(usize::MAX),
            ..DataChannelOptions::default()
        });
        assert!(too_big.contains("16777216"), "{too_big}");
    }

    #[test]
    fn the_range_edges_are_accepted() {
        for value in [MIN_LIVENESS_TIMEOUT_SECS, MAX_LIVENESS_TIMEOUT_SECS] {
            DataChannelOptions {
                liveness_timeout_secs: Some(value),
                ..DataChannelOptions::default()
            }
            .resolve_with(no_environment)
            .expect("edge is valid");
        }
    }

    #[test]
    fn an_environment_value_that_is_not_a_number_is_refused_naming_the_variable() {
        let environment = environment_of(&[(BURST_ENV, "lots")]);
        let error = DataChannelOptions::default()
            .resolve_with(environment)
            .expect_err("not a number");
        assert_eq!(
            error,
            DataChannelSettingsError::NotANumber {
                name: BURST_ENV,
                value: "lots".to_string()
            }
        );
        assert!(error.to_string().contains(BURST_ENV));
        let negative = environment_of(&[(MAX_MESSAGES_PER_SECOND_ENV, "-3")]);
        assert!(matches!(
            DataChannelOptions::default().resolve_with(negative),
            Err(DataChannelSettingsError::NotANumber { .. })
        ));
    }

    #[test]
    fn a_non_unicode_environment_value_is_refused_without_printing_it() {
        let error = DataChannelSettingsError::NotUnicode { name: BURST_ENV };
        let text = error.to_string();
        assert!(
            text.contains(BURST_ENV) && !text.contains('\u{fffd}'),
            "{text}"
        );
    }

    #[test]
    fn the_file_and_the_flag_merge_with_the_flag_winning() {
        let file = FileConfig {
            data_channel_max_message_size: Some(4096),
            data_channel_max_messages_per_second: Some(10),
            data_channel_burst: Some(5),
            data_channel_liveness_timeout_secs: Some(20),
            ..FileConfig::default()
        };
        let args = DataChannelArgs {
            data_channel_max_message_size: Some(8192),
            ..DataChannelArgs::default()
        };
        let merged = DataChannelOptions::merge(&args, &file);
        assert_eq!(merged.max_message_size, Some(8192), "the flag wins");
        assert_eq!(merged.max_messages_per_second, Some(10));
        assert_eq!(merged.burst, Some(5));
        assert_eq!(merged.liveness_timeout_secs, Some(20));
        assert_eq!(
            DataChannelOptions::merge(&DataChannelArgs::default(), &FileConfig::default()),
            DataChannelOptions::default()
        );
    }

    /// The real process environment is what [`DataChannelOptions::resolve`] reads, and a variable
    /// the CLI or file already set is not consulted. Serialised: it sets process variables.
    #[test]
    fn the_process_environment_supplies_each_setting() {
        static ENVIRONMENT: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let _guard = ENVIRONMENT
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for (name, value) in [
            (MAX_MESSAGE_SIZE_ENV, "16384"),
            (MAX_MESSAGES_PER_SECOND_ENV, "77"),
            (BURST_ENV, "13"),
            (LIVENESS_TIMEOUT_SECS_ENV, "21"),
        ] {
            std::env::set_var(name, value);
        }
        let settings = DataChannelOptions::default().resolve();
        for name in [
            MAX_MESSAGE_SIZE_ENV,
            MAX_MESSAGES_PER_SECOND_ENV,
            BURST_ENV,
            LIVENESS_TIMEOUT_SECS_ENV,
        ] {
            std::env::remove_var(name);
        }
        let settings = settings.expect("valid");
        assert_eq!(settings.limits.max_message_size, 16_384);
        assert_eq!(settings.limits.max_messages_per_second, 77);
        assert_eq!(settings.limits.burst, 13);
        assert_eq!(settings.liveness_timeout_secs, 21);
    }
}

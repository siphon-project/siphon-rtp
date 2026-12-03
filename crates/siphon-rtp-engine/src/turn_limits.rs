//! The built-in TURN server's quotas and lifetime cap: five options, each a flag, a config key and
//! an environment variable, resolved flag, then key, then environment, then the server's default.
//!
//! Every one is optional: left unset it keeps the [`TurnConfig`] default (16 allocations per
//! credential, a 3600 s maximum lifetime, no node total, no per-client cap, no byte cap). A value
//! that is set must make sense or the start is refused: zero is never "unlimited" (an unset option
//! is), and a maximum lifetime below the RFC 8656 §3.2 default of 600 s would have the server grant
//! less than the lifetime it advertises.

use siphon_rtp_turn::TurnConfig;

use crate::config::FileConfig;

/// Environment variable of `--turn-max-allocations-per-credential`.
pub(crate) const MAX_ALLOCATIONS_PER_CREDENTIAL_ENV: &str =
    "SIPHON_RTP_TURN_MAX_ALLOCATIONS_PER_CREDENTIAL";
/// Environment variable of `--turn-max-allocations`.
pub(crate) const MAX_ALLOCATIONS_ENV: &str = "SIPHON_RTP_TURN_MAX_ALLOCATIONS";
/// Environment variable of `--turn-max-allocations-per-client`.
pub(crate) const MAX_ALLOCATIONS_PER_CLIENT_ENV: &str =
    "SIPHON_RTP_TURN_MAX_ALLOCATIONS_PER_CLIENT";
/// Environment variable of `--turn-max-lifetime`.
pub(crate) const MAX_LIFETIME_ENV: &str = "SIPHON_RTP_TURN_MAX_LIFETIME";
/// Environment variable of `--turn-max-bytes-per-allocation`.
pub(crate) const MAX_BYTES_PER_ALLOCATION_ENV: &str = "SIPHON_RTP_TURN_MAX_BYTES_PER_ALLOCATION";

/// The default allocation lifetime, RFC 8656 §3.2: a maximum below it is refused.
pub(crate) const RFC_DEFAULT_LIFETIME_SECS: u32 = 600;

/// The command-line half of the five options (flattened into the daemon's arguments).
#[derive(clap::Args, Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TurnLimitArgs {
    /// Most concurrent allocations one TURN credential (username) may hold; one more is refused
    /// with 486 Allocation Quota Reached (RFC 8656 §7.2). Default 16. Config key
    /// `turn_max_allocations_per_credential`; `SIPHON_RTP_TURN_MAX_ALLOCATIONS_PER_CREDENTIAL`.
    #[arg(long, value_name = "COUNT")]
    pub turn_max_allocations_per_credential: Option<usize>,
    /// Most concurrent allocations on the whole node; one more is refused with 486. Default: no cap
    /// beyond the relay port pool. Config key `turn_max_allocations`;
    /// `SIPHON_RTP_TURN_MAX_ALLOCATIONS`.
    #[arg(long, value_name = "COUNT")]
    pub turn_max_allocations: Option<usize>,
    /// Most concurrent allocations one client source IP address may hold, whatever its ports or
    /// credentials (clients behind one NAT share it); one more is refused with 486. Default: no
    /// cap. Config key `turn_max_allocations_per_client`;
    /// `SIPHON_RTP_TURN_MAX_ALLOCATIONS_PER_CLIENT`.
    #[arg(long, value_name = "COUNT")]
    pub turn_max_allocations_per_client: Option<usize>,
    /// Longest lifetime, in seconds, an Allocate or Refresh is granted (RFC 8656 §7.2); at least
    /// 600, the RFC default lifetime. Default 3600. Config key `turn_max_lifetime`;
    /// `SIPHON_RTP_TURN_MAX_LIFETIME`.
    #[arg(long, value_name = "SECONDS")]
    pub turn_max_lifetime: Option<u32>,
    /// Most payload bytes one allocation may relay, both directions together; the allocation that
    /// would pass it is ended. Default: no cap. Config key `turn_max_bytes_per_allocation`;
    /// `SIPHON_RTP_TURN_MAX_BYTES_PER_ALLOCATION`.
    #[arg(long, value_name = "BYTES")]
    pub turn_max_bytes_per_allocation: Option<u64>,
}

/// The five options once flag and config key are merged; the environment fills what is left.
pub type TurnLimits = TurnLimitArgs;

impl TurnLimits {
    /// Merge the command line over the config file: an option given on the command line wins.
    #[must_use]
    pub fn merged(args: TurnLimitArgs, file: &FileConfig) -> Self {
        Self {
            turn_max_allocations_per_credential: args
                .turn_max_allocations_per_credential
                .or(file.turn_max_allocations_per_credential),
            turn_max_allocations: args.turn_max_allocations.or(file.turn_max_allocations),
            turn_max_allocations_per_client: args
                .turn_max_allocations_per_client
                .or(file.turn_max_allocations_per_client),
            turn_max_lifetime: args.turn_max_lifetime.or(file.turn_max_lifetime),
            turn_max_bytes_per_allocation: args
                .turn_max_bytes_per_allocation
                .or(file.turn_max_bytes_per_allocation),
        }
    }

    /// Fill what flag and key left unset from the environment (`lookup` reads one variable), then
    /// refuse a zero or a maximum lifetime under the RFC default.
    ///
    /// # Errors
    ///
    /// [`TurnLimitsError`] naming the option (and, for the environment, the variable).
    pub fn resolve(
        self,
        lookup: &dyn Fn(&'static str) -> Result<Option<String>, TurnLimitsError>,
    ) -> Result<Self, TurnLimitsError> {
        let environment =
            |name: &'static str| -> Result<Option<u64>, TurnLimitsError> {
                match lookup(name)? {
                    None => Ok(None),
                    Some(text) => text.trim().parse::<u64>().map(Some).map_err(|_| {
                        TurnLimitsError::NotANumber {
                            name,
                            value: text.clone(),
                        }
                    }),
                }
            };
        let count = |name: &'static str| -> Result<Option<usize>, TurnLimitsError> {
            environment(name)?
                .map(|value| {
                    usize::try_from(value).map_err(|_| TurnLimitsError::NotANumber {
                        name,
                        value: value.to_string(),
                    })
                })
                .transpose()
        };
        let lifetime = match self.turn_max_lifetime {
            Some(value) => Some(value),
            None => environment(MAX_LIFETIME_ENV)?
                .map(|value| {
                    u32::try_from(value).map_err(|_| TurnLimitsError::NotANumber {
                        name: MAX_LIFETIME_ENV,
                        value: value.to_string(),
                    })
                })
                .transpose()?,
        };
        let resolved = Self {
            turn_max_allocations_per_credential: match self.turn_max_allocations_per_credential {
                Some(value) => Some(value),
                None => count(MAX_ALLOCATIONS_PER_CREDENTIAL_ENV)?,
            },
            turn_max_allocations: match self.turn_max_allocations {
                Some(value) => Some(value),
                None => count(MAX_ALLOCATIONS_ENV)?,
            },
            turn_max_allocations_per_client: match self.turn_max_allocations_per_client {
                Some(value) => Some(value),
                None => count(MAX_ALLOCATIONS_PER_CLIENT_ENV)?,
            },
            turn_max_lifetime: lifetime,
            turn_max_bytes_per_allocation: match self.turn_max_bytes_per_allocation {
                Some(value) => Some(value),
                None => environment(MAX_BYTES_PER_ALLOCATION_ENV)?,
            },
        };
        resolved.check()?;
        Ok(resolved)
    }

    /// Refuse a zero (an unset option is the unlimited one) and a maximum lifetime below the
    /// RFC 8656 §3.2 default.
    fn check(&self) -> Result<(), TurnLimitsError> {
        let zeroes = [
            (
                "turn-max-allocations-per-credential",
                self.turn_max_allocations_per_credential.map(|v| v as u64),
            ),
            (
                "turn-max-allocations",
                self.turn_max_allocations.map(|v| v as u64),
            ),
            (
                "turn-max-allocations-per-client",
                self.turn_max_allocations_per_client.map(|v| v as u64),
            ),
            ("turn-max-lifetime", self.turn_max_lifetime.map(u64::from)),
            (
                "turn-max-bytes-per-allocation",
                self.turn_max_bytes_per_allocation,
            ),
        ];
        for (option, value) in zeroes {
            if value == Some(0) {
                return Err(TurnLimitsError::Zero { option });
            }
        }
        if let Some(value) = self.turn_max_lifetime {
            if value < RFC_DEFAULT_LIFETIME_SECS {
                return Err(TurnLimitsError::LifetimeBelowDefault { value });
            }
        }
        Ok(())
    }

    /// Put the set options onto `config`, leave the rest at the server's defaults, then have the
    /// server refuse what cannot work together (a default lifetime above the maximum).
    ///
    /// # Errors
    ///
    /// [`TurnLimitsError::Invalid`] with the server's reason.
    pub fn apply(&self, config: &mut TurnConfig) -> Result<(), TurnLimitsError> {
        if let Some(value) = self.turn_max_allocations_per_credential {
            config.max_allocations_per_user = value;
        }
        config.max_allocations = self.turn_max_allocations.or(config.max_allocations);
        config.max_allocations_per_client = self
            .turn_max_allocations_per_client
            .or(config.max_allocations_per_client);
        if let Some(value) = self.turn_max_lifetime {
            config.max_lifetime = value;
        }
        config.max_bytes_per_allocation = self
            .turn_max_bytes_per_allocation
            .or(config.max_bytes_per_allocation);
        config
            .validate()
            .map_err(|error| TurnLimitsError::Invalid(error.to_string()))
    }
}

/// Why a TURN limit was refused at startup.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum TurnLimitsError {
    /// A limit of zero.
    #[error(
        "--{option} is 0: a limit of zero would refuse every allocation; leave the option unset \
         for no limit"
    )]
    Zero {
        /// The option, in its flag spelling.
        option: &'static str,
    },
    /// A maximum lifetime under the RFC default.
    #[error(
        "--turn-max-lifetime {value} is below the 600 s default allocation lifetime \
         (RFC 8656 §3.2): the server would grant less than it advertises"
    )]
    LifetimeBelowDefault {
        /// The refused value, seconds.
        value: u32,
    },
    /// An environment variable that is not a whole number in range.
    #[error("environment variable {name} is not a non-negative whole number: {value:?}")]
    NotANumber {
        /// The variable.
        name: &'static str,
        /// What it holds.
        value: String,
    },
    /// An environment variable that is not Unicode.
    #[error("environment variable {name} is not valid Unicode")]
    NotUnicode {
        /// The variable.
        name: &'static str,
    },
    /// The server refused the combination.
    #[error("{0}")]
    Invalid(String),
}

/// Read one environment variable for [`TurnLimits::resolve`].
pub(crate) fn process_environment(name: &'static str) -> Result<Option<String>, TurnLimitsError> {
    match std::env::var(name) {
        Ok(value) => Ok(Some(value)),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => Err(TurnLimitsError::NotUnicode { name }),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    fn environment(
        pairs: &[(&'static str, &str)],
    ) -> impl Fn(&'static str) -> Result<Option<String>, TurnLimitsError> {
        let map: HashMap<&'static str, String> = pairs
            .iter()
            .map(|(name, value)| (*name, (*value).to_string()))
            .collect();
        move |name| Ok(map.get(name).cloned())
    }

    fn resolve(
        limits: TurnLimits,
        pairs: &[(&'static str, &str)],
    ) -> Result<TurnLimits, TurnLimitsError> {
        limits.resolve(&environment(pairs))
    }

    #[test]
    fn nothing_set_keeps_every_server_default() {
        let limits = resolve(TurnLimits::default(), &[]).expect("resolve");
        assert_eq!(limits, TurnLimits::default());
        let mut config = TurnConfig::new("realm", "secret");
        let defaults = TurnConfig::new("realm", "secret");
        limits.apply(&mut config).expect("apply");
        assert_eq!(
            config.max_allocations_per_user,
            defaults.max_allocations_per_user
        );
        assert_eq!(config.max_lifetime, 3600);
        assert_eq!(config.max_allocations, None);
        assert_eq!(config.max_allocations_per_client, None);
        assert_eq!(config.max_bytes_per_allocation, None);
    }

    #[test]
    fn each_option_parses_from_its_environment_variable_and_reaches_the_config() {
        let limits = resolve(
            TurnLimits::default(),
            &[
                (MAX_ALLOCATIONS_PER_CREDENTIAL_ENV, "3"),
                (MAX_ALLOCATIONS_ENV, "100"),
                (MAX_ALLOCATIONS_PER_CLIENT_ENV, "5"),
                (MAX_LIFETIME_ENV, "1200"),
                (MAX_BYTES_PER_ALLOCATION_ENV, "1048576"),
            ],
        )
        .expect("resolve");
        let mut config = TurnConfig::new("realm", "secret");
        limits.apply(&mut config).expect("apply");
        assert_eq!(config.max_allocations_per_user, 3);
        assert_eq!(config.max_allocations, Some(100));
        assert_eq!(config.max_allocations_per_client, Some(5));
        assert_eq!(config.max_lifetime, 1200);
        assert_eq!(config.max_bytes_per_allocation, Some(1_048_576));
    }

    #[test]
    fn a_flag_beats_a_config_key_which_beats_the_environment() {
        let file = FileConfig {
            turn_max_allocations: Some(20),
            turn_max_lifetime: Some(900),
            turn_max_allocations_per_client: Some(4),
            ..FileConfig::default()
        };
        let args = TurnLimitArgs {
            turn_max_allocations: Some(10),
            ..TurnLimitArgs::default()
        };
        let merged = TurnLimits::merged(args, &file);
        assert_eq!(merged.turn_max_allocations, Some(10), "flag over key");
        assert_eq!(merged.turn_max_lifetime, Some(900), "key alone");
        let resolved = resolve(
            merged,
            &[
                (MAX_ALLOCATIONS_ENV, "30"),
                (MAX_LIFETIME_ENV, "1000"),
                (MAX_ALLOCATIONS_PER_CLIENT_ENV, "6"),
                (MAX_ALLOCATIONS_PER_CREDENTIAL_ENV, "7"),
            ],
        )
        .expect("resolve");
        assert_eq!(resolved.turn_max_allocations, Some(10), "flag over env");
        assert_eq!(resolved.turn_max_lifetime, Some(900), "key over env");
        assert_eq!(
            resolved.turn_max_allocations_per_client,
            Some(4),
            "key over env"
        );
        assert_eq!(
            resolved.turn_max_allocations_per_credential,
            Some(7),
            "env alone"
        );
        assert_eq!(resolved.turn_max_bytes_per_allocation, None, "default");
    }

    #[test]
    fn a_zero_limit_is_fatal_from_every_source() {
        let from_flag = TurnLimits {
            turn_max_allocations: Some(0),
            ..TurnLimits::default()
        };
        assert_eq!(
            resolve(from_flag, &[]),
            Err(TurnLimitsError::Zero {
                option: "turn-max-allocations"
            })
        );
        for (variable, option) in [
            (
                MAX_ALLOCATIONS_PER_CREDENTIAL_ENV,
                "turn-max-allocations-per-credential",
            ),
            (
                MAX_ALLOCATIONS_PER_CLIENT_ENV,
                "turn-max-allocations-per-client",
            ),
            (
                MAX_BYTES_PER_ALLOCATION_ENV,
                "turn-max-bytes-per-allocation",
            ),
            (MAX_LIFETIME_ENV, "turn-max-lifetime"),
        ] {
            assert_eq!(
                resolve(TurnLimits::default(), &[(variable, "0")]),
                Err(TurnLimitsError::Zero { option }),
                "{variable}"
            );
        }
    }

    #[test]
    fn a_maximum_lifetime_below_the_rfc_default_is_fatal() {
        for value in [1, 599] {
            let limits = TurnLimits {
                turn_max_lifetime: Some(value),
                ..TurnLimits::default()
            };
            assert_eq!(
                resolve(limits, &[]),
                Err(TurnLimitsError::LifetimeBelowDefault { value })
            );
        }
        let at_the_default = TurnLimits {
            turn_max_lifetime: Some(RFC_DEFAULT_LIFETIME_SECS),
            ..TurnLimits::default()
        };
        assert!(resolve(at_the_default, &[]).is_ok());
    }

    #[test]
    fn an_environment_value_that_is_not_a_number_is_fatal_and_named() {
        for bad in ["", "ten", "-1", "1.5", "99999999999999999999999"] {
            let error =
                resolve(TurnLimits::default(), &[(MAX_ALLOCATIONS_ENV, bad)]).expect_err("refused");
            assert_eq!(
                error,
                TurnLimitsError::NotANumber {
                    name: MAX_ALLOCATIONS_ENV,
                    value: bad.to_string()
                }
            );
            assert!(error.to_string().contains(MAX_ALLOCATIONS_ENV));
        }
        // A value too large for a u32 lifetime is refused too, not truncated.
        assert!(matches!(
            resolve(TurnLimits::default(), &[(MAX_LIFETIME_ENV, "4294967296")]),
            Err(TurnLimitsError::NotANumber { .. })
        ));
    }

    #[test]
    fn a_non_unicode_variable_is_fatal() {
        let lookup = |name: &'static str| Err(TurnLimitsError::NotUnicode { name });
        assert!(matches!(
            TurnLimits::default().resolve(&lookup),
            Err(TurnLimitsError::NotUnicode { .. })
        ));
    }

    #[test]
    fn the_server_refuses_what_the_resolver_let_through() {
        // The resolver enforces the 600 s floor, so a default above the maximum can only come from
        // the server's own defaults changing; `apply` still routes through its validation.
        let mut config = TurnConfig::new("realm", "secret");
        config.default_lifetime = 5000;
        let limits = TurnLimits {
            turn_max_lifetime: Some(1000),
            ..TurnLimits::default()
        };
        let Err(TurnLimitsError::Invalid(reason)) = limits.apply(&mut config) else {
            panic!("a default above the maximum must be refused");
        };
        assert!(reason.contains("default_lifetime"), "{reason}");
    }

    #[test]
    fn the_errors_name_the_option_and_the_rfc() {
        assert!(TurnLimitsError::Zero {
            option: "turn-max-allocations"
        }
        .to_string()
        .contains("--turn-max-allocations"));
        assert!(TurnLimitsError::LifetimeBelowDefault { value: 60 }
            .to_string()
            .contains("RFC 8656"));
    }

    #[test]
    fn the_process_environment_reader_reports_unset_as_none() {
        assert_eq!(
            process_environment("SIPHON_RTP_TURN_LIMITS_TEST_NEVER_SET"),
            Ok(None)
        );
    }
}

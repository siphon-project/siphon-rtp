//! The control-plane shared secret: where it comes from and how it is read.

use std::path::PathBuf;

/// Environment variable naming a file that holds the control-plane shared secret.
///
/// The `*_FILE` convention container images use (the Postgres image's, most visibly), and the reason
/// it exists: a compose stack that generates its secrets at first start into a volume reads its
/// environment files on the host *before* any container runs, so a generated secret cannot reach an
/// environment variable without a wrapper shell — which then puts it on a command line or in a
/// shell's process environment.
pub(crate) const CONTROL_SECRET_FILE_ENV: &str = "SIPHON_RTP_CONTROL_SECRET_FILE";

/// Environment variable carrying the control-plane shared secret directly.
pub(crate) const CONTROL_SECRET_ENV: &str = "SIPHON_RTP_CONTROL_SECRET";

/// Resolve the optional control-plane shared secret from a file (`--control-secret-file`, the
/// `SIPHON_RTP_CONTROL_SECRET_FILE` environment variable, or the config file) or from
/// `SIPHON_RTP_CONTROL_SECRET`. Neither form ever appears in argv.
///
/// **Both at once is a fatal startup error**, not a silent preference. The two would be different
/// secrets in every case worth worrying about — a stale variable left in a unit file beside a freshly
/// provisioned volume — and quietly picking one means the operator's controller authenticates against
/// a secret they did not think was in use, which is indistinguishable from the other secret leaking.
///
/// One trailing newline is trimmed (every tool that writes a secret to a file adds one), along with
/// any other surrounding whitespace. An empty or whitespace-only file is refused rather than read as
/// "no secret", since that would silently turn authentication *off* on a node provisioned to require
/// it — the failure mode this option exists to prevent.
pub(crate) fn resolve_control_secret(
    file: Option<&std::path::Path>,
) -> Result<Option<String>, Box<dyn std::error::Error>> {
    let from_env = std::env::var(CONTROL_SECRET_ENV).ok();
    let owned;
    let path = match file {
        Some(path) => Some(path),
        None => match std::env::var(CONTROL_SECRET_FILE_ENV) {
            Ok(value) if !value.is_empty() => {
                owned = PathBuf::from(value);
                Some(owned.as_path())
            }
            _ => None,
        },
    };
    let Some(path) = path else {
        return Ok(from_env);
    };
    if from_env.is_some() {
        return Err(format!(
            "both {CONTROL_SECRET_ENV} and a control-secret file ({}) are set; \
             pick one — refusing to guess which secret the control plane should require",
            path.display()
        )
        .into());
    }
    let contents = std::fs::read_to_string(path).map_err(|error| {
        format!(
            "cannot read control-secret file {}: {error}",
            path.display()
        )
    })?;
    let secret = contents.trim();
    if secret.is_empty() {
        return Err(format!(
            "control-secret file {} is empty; remove the option to run without authentication",
            path.display()
        )
        .into());
    }
    Ok(Some(secret.to_string()))
}

//! The built-in default log filter must quiet the two rtc-dtls hello parsers that warn on every
//! TLS 1.3 extension a DTLS-1.3-capable browser offers, and nothing else. Records reach the
//! subscriber through the `log` bridge exactly as rtc-dtls emits them, so this proves the directive
//! matches the real target string rather than an assumed one.

use std::io::Write;
use std::sync::{Arc, Mutex};

use siphon_rtp_engine::daemon::build_log_filter;
use tracing_subscriber::fmt::MakeWriter;

const CLIENT_HELLO: &str = "rtc_dtls::handshake::handshake_message_client_hello";
const SERVER_HELLO: &str = "rtc_dtls::handshake::handshake_message_server_hello";

#[derive(Clone, Default)]
struct Capture(Arc<Mutex<Vec<u8>>>);

impl Write for Capture {
    fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
        if let Ok(mut inner) = self.0.lock() {
            inner.extend_from_slice(buffer);
        }
        Ok(buffer.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for Capture {
    type Writer = Capture;
    fn make_writer(&'a self) -> Capture {
        self.clone()
    }
}

/// Run `emit` under a subscriber filtered by `build_log_filter(configured)` and return its output.
fn captured(configured: Option<&str>, emit: impl FnOnce()) -> String {
    // One process-wide `log` -> tracing bridge, installed the way `init_tracing` installs it. Behind a
    // `Once`: `try_init` sets the global subscriber before the bridge, so a test racing it would
    // emit records before the bridge exists and lose them.
    static BRIDGE: std::sync::Once = std::sync::Once::new();
    BRIDGE.call_once(|| {
        let _ = tracing_subscriber::fmt()
            .with_writer(std::io::sink)
            .try_init();
    });
    let capture = Capture::default();
    let subscriber = tracing_subscriber::fmt()
        .with_env_filter(build_log_filter(configured))
        .with_writer(capture.clone())
        .with_ansi(false)
        .finish();
    tracing::subscriber::with_default(subscriber, emit);
    let bytes = capture
        .0
        .lock()
        .map(|inner| inner.clone())
        .unwrap_or_default();
    String::from_utf8_lossy(&bytes).into_owned()
}

#[test]
fn default_filter_quiets_the_hello_extension_warnings_only() {
    let output = captured(None, || {
        log::warn!(target: CLIENT_HELLO, "Unsupported Extension Type 0 45");
        log::warn!(target: SERVER_HELLO, "Unsupported Extension Type 0 43");
        log::warn!(target: "rtc_dtls::handshake::handshake_message_certificate", "other dtls warning");
        log::warn!(target: "siphon_rtp_engine::server", "siphon warning");
        log::info!(target: "siphon_rtp_engine::server", "siphon info");
    });
    assert!(!output.contains("Unsupported Extension Type"), "{output}");
    assert!(output.contains("other dtls warning"), "{output}");
    assert!(output.contains("siphon warning"), "{output}");
    assert!(output.contains("siphon info"), "{output}");
}

#[test]
fn explicit_filter_is_used_verbatim() {
    let output = captured(Some("warn"), || {
        log::warn!(target: CLIENT_HELLO, "Unsupported Extension Type 0 51");
    });
    assert!(
        output.contains("Unsupported Extension Type 0 51"),
        "{output}"
    );
}

#[test]
fn operator_directive_on_a_hello_module_works() {
    let output = captured(
        Some("info,rtc_dtls::handshake::handshake_message_client_hello=error"),
        || {
            log::warn!(target: CLIENT_HELLO, "Unsupported Extension Type 0 45");
            log::warn!(target: SERVER_HELLO, "server hello warning");
        },
    );
    assert!(!output.contains("Unsupported Extension Type"), "{output}");
    assert!(output.contains("server hello warning"), "{output}");
}

#[test]
fn invalid_explicit_filter_falls_back_to_the_built_in_default() {
    let output = captured(Some("not a [valid directive"), || {
        log::warn!(target: CLIENT_HELLO, "Unsupported Extension Type 0 45");
        log::warn!(target: "siphon_rtp_engine::server", "siphon warning");
    });
    assert!(!output.contains("Unsupported Extension Type"), "{output}");
    assert!(output.contains("siphon warning"), "{output}");
}

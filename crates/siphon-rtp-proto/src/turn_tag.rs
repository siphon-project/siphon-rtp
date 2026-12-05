//! The **TURN tag**: the name that binds one TURN credential to one call.
//!
//! A browser holds its TURN credential by construction. Under the built-in server's default
//! `own-media` peer policy a valid credential can reach every live media endpoint of the node, so a
//! credential handed out for call A could relay into call B (RFC 8656 §21). A controller closes that
//! by naming the call with [`ProfileFlags::turn_tag`](crate::ProfileFlags::turn_tag) on `offer` and
//! `answer`, and minting the browser's credential with the id `tag.<tag>` in the coturn REST
//! username (`<unix-expiry>:tag.<tag>`, whose HMAC covers the whole username, so the id cannot be forged).
//! A TURN allocation made with such a credential then reaches that call's media endpoints and no
//! others.
//!
//! The tag is a plain token, not a secret: it travels inside the username, in the clear.

/// Longest [`ProfileFlags::turn_tag`](crate::ProfileFlags::turn_tag) the engine accepts, in bytes.
pub const MAX_TURN_TAG_LEN: usize = 64;

/// Whether `tag` is a valid TURN tag: 1 to [`MAX_TURN_TAG_LEN`] bytes of `[A-Za-z0-9._~-]`.
///
/// The set is the RFC 3986 §2.3 unreserved characters. It excludes `:`, the separator of the REST
/// username (`<expiry>:tag.<tag>`), so a tag can never be read as part of the expiry or as a second id,
/// and it excludes every byte that needs quoting in a log line, a metric label or a URL.
#[must_use]
pub fn is_valid_turn_tag(tag: &str) -> bool {
    !tag.is_empty()
        && tag.len() <= MAX_TURN_TAG_LEN
        && tag
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'~' | b'-'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_the_unreserved_set() {
        for tag in [
            "a",
            "call-1",
            "A.b_c~d-9",
            "7f9a2b1c",
            &"x".repeat(MAX_TURN_TAG_LEN),
        ] {
            assert!(is_valid_turn_tag(tag), "{tag}");
        }
    }

    #[test]
    fn refuses_empty_too_long_and_anything_outside_the_set() {
        assert!(!is_valid_turn_tag(""));
        assert!(!is_valid_turn_tag(&"x".repeat(MAX_TURN_TAG_LEN + 1)));
        for tag in [
            "a:b", "a b", "a/b", "a%41", "a\u{e9}", "a\n", "a@b", "a\"b", "a=b", "\u{0}",
        ] {
            assert!(!is_valid_turn_tag(tag), "{tag:?}");
        }
    }

    #[test]
    fn the_length_bound_is_in_bytes_not_characters() {
        // 33 two-byte characters are 66 bytes, and not in the set anyway; the length is read in bytes.
        assert!(!is_valid_turn_tag(&"\u{e9}".repeat(33)));
        assert_eq!(MAX_TURN_TAG_LEN, 64);
    }
}

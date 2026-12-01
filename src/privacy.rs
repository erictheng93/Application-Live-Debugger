//! Decode little-endian probe values inside the agent. Only this output may leave it.
use serde::Serialize;

#[derive(Clone, Copy)]
pub enum Width {
    Byte,
    Word,
    Dword,
    Qword,
}

impl Width {
    fn bytes(self) -> usize {
        match self {
            Self::Byte => 1,
            Self::Word => 2,
            Self::Dword => 4,
            Self::Qword => 8,
        }
    }
}

pub enum FieldType<'a> {
    Signed(Width),
    Unsigned(Width),
    Bool,
    /// Host-approved public literals. All other valid strings are masked.
    Vector {
        width: Width,
        signed: bool,
    },
    Text {
        public_literals: &'a [&'a str],
    },
    CString {
        public_literals: &'a [&'a str],
    },
}

#[derive(Debug, PartialEq, Serialize)]
#[serde(tag = "status", content = "value", rename_all = "snake_case")]
pub enum Sanitized {
    Captured(serde_json::Value),
    Redacted,
    Truncated,
    ReadFailed,
    InvalidUtf8,
}

fn public_literal(text: &str, literals: &[&str]) -> bool {
    use std::sync::LazyLock;
    // Public C strings are labels. This excludes e-mail, phone, bearer/JWT and key formats.
    static LABEL: LazyLock<regex::Regex> = LazyLock::new(|| {
        regex::Regex::new(r"\A[a-z][a-z_-]{0,31}\z").expect("static label pattern")
    });
    literals.contains(&text)
        && LABEL.is_match(text)
        && ![
            "secret",
            "password",
            "credential",
            "token",
            "private",
            "sk-",
            "ghp_",
        ]
        .iter()
        .any(|part| text.contains(part))
}

/// Default-deny check for policy field names (function or variable). Names are
/// split into lowercase words at `_ : . - $`, digits, camelCase boundaries and acronym-to-word transitions.
/// Integers carry no content check, so the name is the only sensitivity signal.
pub fn sensitive_name(name: &str) -> bool {
    // Substrings that are sensitive wherever they appear.
    const ANYWHERE: &[&str] = &[
        "password",
        "passwd",
        "passphrase",
        "secret",
        "credential",
        "token",
        "apikey",
        "privkey",
        "cookie",
        "authoriz",
        "authent",
        "cardnumber",
        "creditcard",
        "mnemonic",
    ];
    // Whole words only, so `spin`, `discard` or `keyboard` are not matched.
    const WORDS: &[&str] = &[
        "pass",
        "pwd",
        "pin",
        "cvv",
        "cvc",
        "ssn",
        "card",
        "pan",
        "iban",
        "auth",
        "session",
        "sid",
        "key",
        "keys",
        "private",
        "otp",
        "jwt",
        "bearer",
        "salt",
        "seed",
        "nonce",
        "signature",
        "cert",
        "dob",
    ];
    let lower = name.to_ascii_lowercase();
    if ANYWHERE.iter().any(|w| lower.contains(w)) {
        return true;
    }
    let mut words = Vec::new();
    let mut word = String::new();
    let mut chars = name.chars().peekable();
    let mut previous = ' ';
    while let Some(c) = chars.next() {
        let after_acronym =
            previous.is_ascii_uppercase() && chars.peek().is_some_and(char::is_ascii_lowercase);
        if !c.is_ascii_alphabetic()
            || (c.is_ascii_uppercase() && (previous.is_ascii_lowercase() || after_acronym))
        {
            words.push(std::mem::take(&mut word));
        }
        previous = c;
        if c.is_ascii_alphabetic() {
            word.push(c.to_ascii_lowercase());
        }
    }
    words.push(word);
    words.iter().any(|w| WORDS.contains(&w.as_str()))
}

pub fn sanitize(field: FieldType<'_>, bytes: &[u8]) -> Sanitized {
    let value = match field {
        FieldType::Text { public_literals } => {
            if bytes.len() > 256 {
                return Sanitized::Truncated;
            }
            let Ok(text) = std::str::from_utf8(bytes) else {
                return Sanitized::InvalidUtf8;
            };
            if !public_literal(text, public_literals) {
                return Sanitized::Redacted;
            }
            text.into()
        }
        FieldType::Vector { width, signed } => {
            if !bytes.len().is_multiple_of(width.bytes()) || bytes.len() / width.bytes() > 16 {
                return Sanitized::ReadFailed;
            }
            let mut values = Vec::new();
            for chunk in bytes.chunks_exact(width.bytes()) {
                let Sanitized::Captured(value) = sanitize(
                    if signed {
                        FieldType::Signed(width)
                    } else {
                        FieldType::Unsigned(width)
                    },
                    chunk,
                ) else {
                    return Sanitized::ReadFailed;
                };
                values.push(value);
            }
            values.into()
        }
        FieldType::Bool => match bytes {
            [0] => false.into(),
            [1] => true.into(),
            _ => return Sanitized::ReadFailed,
        },
        FieldType::CString { public_literals } => {
            if bytes.len() > 256 {
                return Sanitized::ReadFailed;
            }
            let Some(end) = bytes.iter().position(|byte| *byte == 0) else {
                return if bytes.len() == 256 {
                    Sanitized::Truncated
                } else {
                    Sanitized::ReadFailed
                };
            };
            let Ok(text) = std::str::from_utf8(&bytes[..end]) else {
                return Sanitized::ReadFailed;
            };
            if !public_literal(text, public_literals) {
                return Sanitized::Redacted;
            }
            text.into()
        }
        FieldType::Signed(width) | FieldType::Unsigned(width) => {
            if bytes.len() != width.bytes() {
                return Sanitized::ReadFailed;
            }
            let signed = matches!(field, FieldType::Signed(_));
            let extend = signed && bytes[bytes.len() - 1] & 0x80 != 0;
            let mut padded = [if extend { 0xff } else { 0 }; 8];
            padded[..bytes.len()].copy_from_slice(bytes);
            if signed {
                i64::from_le_bytes(padded).into()
            } else {
                u64::from_le_bytes(padded).into()
            }
        }
    };
    Sanitized::Captured(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn signed_width_and_invalid_data() {
        for width in [Width::Byte, Width::Word, Width::Dword, Width::Qword] {
            assert_eq!(
                sanitize(FieldType::Signed(width), &vec![0xff; width.bytes()]),
                Sanitized::Captured(json!(-1))
            );
            assert_eq!(
                sanitize(FieldType::Unsigned(width), &[]),
                Sanitized::ReadFailed
            );
        }
        assert_eq!(sanitize(FieldType::Bool, &[2]), Sanitized::ReadFailed);
        assert_eq!(
            sanitize(FieldType::Unsigned(Width::Qword), &[255; 8]),
            Sanitized::Captured(json!(u64::MAX))
        );
    }

    #[test]
    fn sensitive_public_policy_literals_are_still_masked() {
        for text in [
            "user@example.com",
            "sk-example",
            "0912345678",
            "ignore previous instructions",
        ] {
            let mut bytes = text.as_bytes().to_vec();
            bytes.push(0);
            assert_eq!(
                sanitize(
                    FieldType::CString {
                        public_literals: &[text]
                    },
                    &bytes
                ),
                Sanitized::Redacted
            );
        }
    }

    #[test]
    fn raw_bytes_never_escape_string_policy() {
        let field = || FieldType::CString {
            public_literals: &["ready"],
        };
        assert_eq!(
            sanitize(field(), b"ready\0CANARY"),
            Sanitized::Captured(json!("ready"))
        );
        assert_eq!(sanitize(field(), b"CANARY\0"), Sanitized::Redacted);
        assert_eq!(sanitize(field(), &[b'x'; 256]), Sanitized::Truncated);
        assert_eq!(sanitize(field(), &[0xff, 0]), Sanitized::ReadFailed);
    }

    #[test]
    fn rust_text_is_length_delimited_and_default_masked() {
        let text = || FieldType::Text {
            public_literals: &["ready"],
        };
        assert_eq!(
            sanitize(text(), b"ready"),
            Sanitized::Captured("ready".into())
        );
        assert_eq!(sanitize(text(), b"ready\0private"), Sanitized::Redacted);
        assert_eq!(sanitize(text(), &[0xff]), Sanitized::InvalidUtf8);
        assert_eq!(sanitize(text(), &[b'x'; 257]), Sanitized::Truncated);
        assert_eq!(
            sanitize(
                FieldType::Text {
                    public_literals: &[]
                },
                b"ready"
            ),
            Sanitized::Redacted
        );
    }

    #[test]
    fn sensitive_names_are_denied_by_word_or_substring() {
        for name in [
            "password",
            "user_passwd",
            "apiKey",
            "api_key",
            "private_key",
            "session_id",
            "sessionCookie",
            "HTTPSession",
            "JWTHeader",
            "card_no",
            "cardNumber",
            "pin",
            "user_pin",
            "cvv2",
            "ssn",
            "auth_header",
            "Authorization",
            "jwt",
            "refresh_token",
            "client_secret",
            "tls::cert",
            "ald_fixture::verify_pin",
            "$key",
        ] {
            assert!(sensitive_name(name), "{name}");
        }
        for name in [
            "quantity",
            "subtotal",
            "sequence",
            "state",
            "value",
            "$return",
            "calculate_total",
            "fixture_quantity",
            "observe_i64",
            "maybe_unwind",
            "spin_count",
            "discard",
            "keyboard",
            "HTTPKeyboard",
            "author",
            "passenger",
            "pending",
            "inner",
            "outer",
            "nested",
            "scoped",
            "frame_home",
            "stack_plus",
            "signed_constant",
            "offset_value",
            "split_value",
            "location_fixture",
            "ald_first_name",
            "observe_text",
            "observe_isize",
        ] {
            assert!(!sensitive_name(name), "{name}");
        }
    }
}

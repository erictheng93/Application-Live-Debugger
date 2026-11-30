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

pub fn sanitize(field: FieldType<'_>, bytes: &[u8]) -> Sanitized {
    let value = match field {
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
}

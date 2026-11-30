//! Identity and file offsets for the exact ELF bytes approved by the host.
use object::{Architecture, BinaryFormat, Object, ObjectKind, ObjectSection, ObjectSegment};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const MAX_ELF_BYTES: usize = 256 * 1024 * 1024;

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq, Debug)]
#[serde(deny_unknown_fields)]
pub struct ArtifactId {
    pub build_id: String,
    pub sha256: String,
}

/// Supplied by the trusted build/approval process for exactly these executable bytes.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(from = "EvidenceInput")]
pub struct BuildEvidence {
    pub sha256: String,
    pub distinct_functions: std::collections::BTreeMap<String, u64>,
}

// Accept the previous manifest format. Its retired return whitelist has no
// authority over the decoder; continue rejecting other unrecognized keys.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EvidenceInput {
    sha256: String,
    distinct_functions: std::collections::BTreeMap<String, u64>,
    #[serde(default, rename = "non_unwinding_functions")]
    _legacy: Option<Vec<String>>,
}

impl From<EvidenceInput> for BuildEvidence {
    fn from(input: EvidenceInput) -> Self {
        Self {
            sha256: input.sha256,
            distinct_functions: input.distinct_functions,
        }
    }
}

impl BuildEvidence {
    pub fn site<'a>(
        evidence: Option<&'a Self>,
        id: &ArtifactId,
        function: &str,
    ) -> Result<(&'a str, u64), &'static str> {
        let evidence = evidence.ok_or("ambiguous_symbol")?;
        if evidence.sha256 != id.sha256 {
            return Err("build_mismatch");
        }
        let mut sites = evidence.distinct_functions.iter().filter(|(name, _)| {
            name.as_str() == function
                || (!function.contains("::") && name.rsplit("::").next() == Some(function))
        });
        let (canonical, pc) = sites.next().ok_or("ambiguous_symbol")?;
        if sites.next().is_some()
            || *pc == 0
            || evidence
                .distinct_functions
                .iter()
                .any(|(other, value)| other != canonical && value == pc)
        {
            return Err("ambiguous_symbol");
        }
        Ok((canonical, *pc))
    }
}

pub struct Artifact<'a> {
    pub id: ArtifactId,
    pub(crate) file: object::File<'a>,
}

impl<'a> Artifact<'a> {
    pub fn parse(bytes: &'a [u8]) -> Result<Self, &'static str> {
        Self::parse_expected(bytes, None)
    }

    /// Check the host-issued content digest before handing any bytes to an ELF parser.
    pub fn parse_approved(bytes: &'a [u8], expected: &ArtifactId) -> Result<Self, &'static str> {
        Self::parse_expected(bytes, Some(expected))
    }

    fn parse_expected(
        bytes: &'a [u8],
        expected: Option<&ArtifactId>,
    ) -> Result<Self, &'static str> {
        if bytes.len() > MAX_ELF_BYTES {
            return Err("artifact_too_large");
        }
        let sha256 = hex::encode(Sha256::digest(bytes));
        if expected.is_some_and(|id| id.sha256 != sha256) {
            return Err("build_mismatch");
        }
        let file = object::File::parse(bytes).map_err(|_| "malformed_elf")?;
        if file.format() != BinaryFormat::Elf
            || file.architecture() != Architecture::X86_64
            || !file.is_little_endian()
            || !matches!(file.kind(), ObjectKind::Executable | ObjectKind::Dynamic)
        {
            return Err("unsupported_target");
        }
        let build_id = file
            .build_id()
            .map_err(|_| "malformed_elf")?
            .filter(|id| !id.is_empty() && id.len() <= 64)
            .ok_or("missing_build_id")?;
        if file
            .section_by_name(".debug_info")
            .is_none_or(|section| section.size() == 0)
        {
            return Err("no_debug_info");
        }
        let id = ArtifactId {
            build_id: hex::encode(build_id),
            sha256,
        };
        let image = Self { file, id };
        if let Some(expected) = expected {
            image.verify(expected)?;
        }
        Ok(image)
    }

    pub fn verify(&self, expected: &ArtifactId) -> Result<(), &'static str> {
        if &self.id == expected {
            Ok(())
        } else {
            Err("build_mismatch")
        }
    }

    /// Convert a link-time instruction address to an executable, file-backed offset.
    pub fn instruction_offset(&self, pc: u64) -> Result<u64, &'static str> {
        Ok(self.executable_bytes(pc, 1)?.0)
    }

    pub(crate) fn executable_bytes(
        &self,
        pc: u64,
        length: u64,
    ) -> Result<(u64, &'a [u8]), &'static str> {
        let mut offset = None;
        for segment in self.file.segments() {
            if !matches!(segment.flags(), object::SegmentFlags::Elf { p_type: object::elf::PT_LOAD, p_flags } if p_flags & object::elf::PF_X == object::elf::PF_X)
            {
                continue;
            }
            let (base, size) = segment.file_range();
            if let Some(delta) = pc.checked_sub(segment.address()).filter(|d| *d < size) {
                if offset.is_some() {
                    return Err("ambiguous_location");
                }
                let pos = base.checked_add(delta).ok_or("malformed_elf")?;
                let bytes = segment
                    .data_range(pc, length)
                    .map_err(|_| "malformed_elf")?
                    .ok_or("invalid_pc")?;
                offset = Some((pos, bytes));
            }
        }
        offset.ok_or("invalid_pc")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_claims_bind_exact_image_and_distinct_return_site() {
        let id = ArtifactId {
            build_id: "id".into(),
            sha256: "digest".into(),
        };
        let mut evidence = BuildEvidence {
            sha256: "digest".into(),
            distinct_functions: [("a::f".into(), 1), ("b::f".into(), 2)].into(),
        };
        assert_eq!(
            BuildEvidence::site(None, &id, "a::f"),
            Err("ambiguous_symbol")
        );
        assert_eq!(
            BuildEvidence::site(Some(&evidence), &id, "f"),
            Err("ambiguous_symbol")
        );
        assert_eq!(
            BuildEvidence::site(Some(&evidence), &id, "a::f"),
            Ok(("a::f", 1))
        );
        assert_eq!(
            BuildEvidence::site(Some(&evidence), &id, "b::f"),
            Ok(("b::f", 2))
        );
        evidence.distinct_functions.insert("other".into(), 1);
        assert_eq!(
            BuildEvidence::site(Some(&evidence), &id, "a::f"),
            Err("ambiguous_symbol")
        );
        evidence.sha256 = "other".into();
        assert_eq!(
            BuildEvidence::site(Some(&evidence), &id, "a::f"),
            Err("build_mismatch")
        );
    }

    #[test]
    fn legacy_manifests_roundtrip_without_the_retired_allowlist() {
        let input =
            r#"{"sha256":"abc","distinct_functions":{"f":42},"non_unwinding_functions":[]}"#;
        let evidence: BuildEvidence = serde_json::from_str(input).unwrap();
        assert_eq!(evidence.distinct_functions["f"], 42);
        assert_eq!(
            serde_json::to_string(&evidence).unwrap(),
            r#"{"sha256":"abc","distinct_functions":{"f":42}}"#
        );
        assert!(
            serde_json::from_str::<BuildEvidence>(
                &input.replace("non_unwinding_functions", "unknown")
            )
            .is_err()
        );
    }

    #[test]
    fn approval_checks_content_before_parsing() {
        let data = b"unapproved non-ELF bytes";
        let mut id = ArtifactId {
            build_id: String::new(),
            sha256: String::new(),
        };
        assert_eq!(
            Artifact::parse_approved(data, &id).err(),
            Some("build_mismatch")
        );
        id.sha256 = hex::encode(Sha256::digest(data));
        assert_eq!(
            Artifact::parse_approved(data, &id).err(),
            Some("malformed_elf")
        );
    }
}

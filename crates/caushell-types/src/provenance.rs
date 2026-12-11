use serde::{Deserialize, Serialize};

use crate::{CommandSequenceNo, ResolvedPathPurpose, ResolvedPathRole, RuntimeProducedValueKind};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProvenanceEndpointKind {
    Url,
    HostPort,
    /// Route constrained by the local listener; the remote address is unknown.
    ListenerResponse,
    SocketPath,
    RemoteSpec,
    EmailAddress,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProvenanceEndpointUsage {
    /// A declared possible connection route, not a logical upload/download.
    TransportTarget,
    FetchSource,
    UploadTarget,
    ControlPlane,
    GenericEndpoint,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ProvenanceVariableValueState {
    Structured {
        value: crate::StructuredShellValue,
    },
    ExactScalar {
        value: String,
    },
    RuntimeProduced {
        value: String,
        value_kind: RuntimeProducedValueKind,
    },
    OpaqueDynamic {
        repr: String,
    },
    RuntimeInput {
        source: RuntimeInputSource,
        capture: RuntimeInputCapture,
    },
}

impl ProvenanceVariableValueState {
    pub fn exact_scalar(value: impl Into<String>) -> Self {
        Self::ExactScalar {
            value: value.into(),
        }
    }

    pub fn runtime_produced(
        value: impl Into<String>,
        value_kind: RuntimeProducedValueKind,
    ) -> Self {
        Self::RuntimeProduced {
            value: value.into(),
            value_kind,
        }
    }

    pub fn opaque_dynamic(repr: impl Into<String>) -> Self {
        Self::OpaqueDynamic { repr: repr.into() }
    }

    pub fn runtime_input(source: RuntimeInputSource, capture: RuntimeInputCapture) -> Self {
        Self::RuntimeInput { source, capture }
    }

    pub fn structured(value: crate::StructuredShellValue) -> Self {
        Self::Structured { value }
    }
}

impl From<&crate::SessionVariableValue> for ProvenanceVariableValueState {
    fn from(value: &crate::SessionVariableValue) -> Self {
        use crate::SessionVariableValue as V;
        match value {
            V::ExactScalar(value) => Self::exact_scalar(value),
            V::RuntimeProduced { value, kind } => Self::runtime_produced(value, *kind),
            V::OpaqueDynamic { repr } => Self::opaque_dynamic(repr),
            V::RuntimeInput { source, capture } => Self::runtime_input(*source, capture.clone()),
            V::Structured(value) => Self::structured(value.clone()),
        }
    }
}

impl From<&ProvenanceVariableValueState> for crate::SessionVariableValue {
    fn from(value: &ProvenanceVariableValueState) -> Self {
        use ProvenanceVariableValueState as V;
        match value {
            V::ExactScalar { value } => Self::exact_scalar(value),
            V::RuntimeProduced { value, value_kind } => Self::runtime_produced(value, *value_kind),
            V::OpaqueDynamic { repr } => Self::opaque_dynamic(repr),
            V::RuntimeInput { source, capture } => Self::runtime_input(*source, capture.clone()),
            V::Structured { value } => Self::structured(value.clone()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ProvenanceMaterializedValueState {
    ExactScalar {
        value: String,
    },
    RuntimeProduced {
        value: String,
        value_kind: RuntimeProducedValueKind,
    },
    MissingBinding {
        variable_name: String,
    },
    UnsupportedDynamicBinding {
        variable_name: String,
        repr: String,
    },
    UnsupportedDynamicText {
        text: String,
    },
    UnsafeUnquotedScalar {
        variable_name: String,
        value: String,
    },
    RequiresRuntimeInput {
        source: RuntimeInputSource,
    },
    RequiresImplicitInput {
        source: ImplicitInputSource,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeInputSource {
    StdinPayload,
    StdinData,
    InteractiveSession,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImplicitInputSource {
    StdinPayload,
    StdinData,
    InteractiveSession,
    DispatchOutput,
    CommandSubstitution,
    InheritedEnvironment,
    /// A tool-owned configuration source whose executable value is still unknown.
    ToolConfiguration,
    /// A statically bounded member of a shell for-loop's evaluated word list.
    ShellIteration,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RuntimeArgumentDomain {
    Unbounded,
    /// A nonempty relative pathname that starts with a hexadecimal digit
    /// and contains only lowercase hexadecimal digits and slashes.
    HexadecimalRelativePath,
    /// An empty field or one ASCII filename in the working directory. The
    /// filename cannot begin with an option marker or be "." or "..".
    LocalFilenameOrEmpty,
    /// One nonempty shell-generated basename with already-decoded affixes.
    /// The variable portion may begin with a native option marker.
    LocalBasename { prefix: String, suffix: String },
    /// One NUL-decoded size/path column projection, including a possibly
    /// truncated final record: empty, decimal size, a prefix of the ordinary
    /// relative root, or that root plus at most one filename component.
    /// A truncated component can be "." or "..", so the cwd is inclusive.
    ShallowPathColumn { root: String },
    /// Prefix + a nonempty ASCII-alphanumeric run + suffix. No particular
    /// generated filename or filesystem object is asserted.
    GeneratedFileName {
        prefix: String,
        suffix: String,
    },
    /// One argv field enclosing arithmetic stdout, which may be empty.
    /// The capture can contain decimal digits, signs and ASCII whitespace.
    ArithmeticTemplate {
        prefix: String,
        suffix: String,
    },
    /// Decoded affixes surrounding possibly empty numeric calendar output.
    CalendarFilename { prefix: String, suffix: String },
    /// Unknown native argv data surrounded by already-decoded literal bytes.
    /// This is a spelling bound only, not a path containment or content proof.
    TextTemplate {
        prefix: String,
        suffix: String,
    },
    /// Exactly one decoded argv field, chosen from a complete finite set.
    LiteralSet { values: Vec<String> },
    /// Producer argv-spelling anchors, including the root itself and emitted
    /// descendant spellings. Preserve slashes/dots until string transforms
    /// finish; normalized containment alone is not this stronger contract.
    PathSet {
        roots: Vec<String>,
        may_escape: bool,
        /// A literal suffix shared by the basenames of all emitted members.
        /// This never narrows the directory anchors or certifies a path.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        basename_suffix: Option<String>,
        /// The producer guarantees that no emitted argument contains "//".
        /// This is a spelling fact, independent of containment.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        no_adjacent_slashes: bool,
        /// Each native spelling is "." or starts with "./", and its path
        /// components contain no parent traversal. This is independent of
        /// the filesystem and does not certify the target namespace.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        dot_relative_components: bool,
        /// Native callback spelling is a leaf, optionally prefixed with "./".
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        execdir_leaf: bool,
    },
    /// One path-valued input surrounded by already-decoded argv bytes.
    /// Roots retain their producer spelling; affixes are not shell source.
    PathTemplate {
        roots: Vec<String>,
        may_escape: bool,
        prefix: String,
        suffix: String,
    },
}

/// Complete alphabet of the arithmetic stdout contract.
pub const ARITHMETIC_STDOUT_CHARS: &str = "0123456789+- \t\n\r\x0b\x0c";

impl RuntimeArgumentDomain {
    pub fn is_shallow_path_column_root(root: &str) -> bool {
        root.len() <= 255
            && root.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
            && root.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
    }

    pub fn has_dot_relative_components(&self) -> bool {
        matches!(self, Self::PathSet {
            roots, may_escape: false, dot_relative_components: true, ..
        } if roots.as_slice() == ["."])
    }

    pub fn has_execdir_leaf(&self) -> bool {
        matches!(self, Self::PathSet {
            roots, may_escape: false, execdir_leaf: true, ..
        } if roots.as_slice() == ["."])
    }

    pub fn is_spelling_template(&self) -> bool {
        matches!(
            self,
            Self::TextTemplate { .. } | Self::ArithmeticTemplate { .. } | Self::CalendarFilename { .. }
        )
    }

    pub fn unquoted_generated_field(&self) -> bool {
        matches!(self, Self::GeneratedFileName { prefix, suffix }
            if !prefix.chars().chain(suffix.chars()).any(|c| c.is_whitespace() || matches!(c, '*' | '?' | '[' | '\0')))
    }

    /// Preserve a single replacement relation without evaluating filenames.
    /// Repeated placeholders remain unbounded. Unknown input retains literal
    /// affixes without acquiring path bounds. Nested affixes flatten, so the
    /// metadata cannot grow a recursive domain tree.
    pub fn substitute_into(&self, template: &str, placeholder: &str) -> Self {
        if placeholder.is_empty() || template.len() > 4096 {
            return Self::Unbounded;
        }
        let Some((prefix, suffix)) = template.split_once(placeholder) else {
            return Self::Unbounded;
        };
        if suffix.contains(placeholder) {
            return Self::Unbounded;
        }
        if prefix.is_empty() && suffix.is_empty() {
            return self.clone();
        }
        let (roots, may_escape, prefix, suffix) = match self {
            Self::GeneratedFileName {
                prefix: inner_prefix,
                suffix: inner_suffix,
            } => {
                if prefix.len() + suffix.len() + inner_prefix.len() + inner_suffix.len() > 4096 {
                    return Self::Unbounded;
                }
                return Self::GeneratedFileName {
                    prefix: format!("{prefix}{inner_prefix}"),
                    suffix: format!("{inner_suffix}{suffix}"),
                };
            }
            Self::LocalBasename {
                prefix: inner_prefix,
                suffix: inner_suffix,
            } if prefix.len() + suffix.len() + inner_prefix.len() + inner_suffix.len() <= 4096
                && !prefix.chars().chain(suffix.chars()).any(|ch| matches!(ch, '/' | '\0')) =>
            {
                return Self::LocalBasename {
                    prefix: format!("{prefix}{inner_prefix}"),
                    suffix: format!("{inner_suffix}{suffix}"),
                };
            }
            Self::ArithmeticTemplate {
                prefix: inner_prefix,
                suffix: inner_suffix,
            } => {
                if prefix.len() + suffix.len() + inner_prefix.len() + inner_suffix.len() > 4096 {
                    return Self::Unbounded;
                }
                return Self::ArithmeticTemplate {
                    prefix: format!("{prefix}{inner_prefix}"),
                    suffix: format!("{inner_suffix}{suffix}"),
                };
            }
            Self::PathSet { roots, may_escape, .. } => {
                (roots, *may_escape, prefix.to_string(), suffix.to_string())
            }
            Self::PathTemplate {
                roots,
                may_escape,
                prefix: inner_prefix,
                suffix: inner_suffix,
            } => {
                if prefix.len() + suffix.len() + inner_prefix.len() + inner_suffix.len() > 4096 {
                    return Self::Unbounded;
                }
                (
                    roots,
                    *may_escape,
                    format!("{prefix}{inner_prefix}"),
                    format!("{inner_suffix}{suffix}"),
                )
            }
            Self::CalendarFilename {
                prefix: inner_prefix,
                suffix: inner_suffix,
            } => {
                if prefix.len() + suffix.len() + inner_prefix.len() + inner_suffix.len() > 4096 {
                    return Self::Unbounded;
                }
                return Self::CalendarFilename {
                    prefix: format!("{prefix}{inner_prefix}"),
                    suffix: format!("{inner_suffix}{suffix}"),
                };
            }
            Self::Unbounded | Self::HexadecimalRelativePath | Self::LocalFilenameOrEmpty
            | Self::LocalBasename { .. } | Self::ShallowPathColumn { .. } => {
                return Self::TextTemplate {
                    prefix: prefix.to_string(),
                    suffix: suffix.to_string(),
                };
            }
            Self::TextTemplate {
                prefix: inner_prefix,
                suffix: inner_suffix,
            } => {
                if prefix.len() + suffix.len() + inner_prefix.len() + inner_suffix.len() > 4096 {
                    return Self::Unbounded;
                }
                return Self::TextTemplate {
                    prefix: format!("{prefix}{inner_prefix}"),
                    suffix: format!("{inner_suffix}{suffix}"),
                };
            }
            Self::LiteralSet { values } => {
                if values.iter().any(|value| prefix.len() + value.len() + suffix.len() > 4096) {
                    return Self::Unbounded;
                }
                return Self::LiteralSet {
                    values: values.iter().map(|value| format!("{prefix}{value}{suffix}")).collect(),
                };
            }
        };
        Self::PathTemplate {
            roots: roots.clone(),
            may_escape,
            prefix,
            suffix,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RuntimeInputCapture {
    NotCaptured,
    Descriptor { descriptor: String },
    ContentRef { content_ref: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InlineShellContentCarrier {
    HereString,
    HereDoc,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProvenanceTransformKind {
    Encode,
    Decode,
    Encrypt,
    Decrypt,
    Hash,
    Compress,
    Decompress,
    Generic,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PackageManagerKind {
    Pip,
    Uv,
    Apt,
    Conan,
    Conda,
    Npm,
    Yum,
    Rpm,
    Brew,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PackageLocatorKind {
    RegistryRef,
    LocalPath,
    DirectUrl,
    VcsUrl,
    RequirementFile,
    UnknownDynamic,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ProvenanceArtifact {
    /// A statically identified inherited stream, not captured runtime bytes.
    DescriptorStream {
        scope: String,
        descriptor: String,
        unresolved: bool,
        version: u64,
    },
    PathContent {
        path: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        version: Option<u64>,
    },
    /// Content selected by a bounded or unresolved path operand. This is not
    /// an expanded filename, a directory read, or proof that any file exists.
    PathSelectionContent {
        resolution: crate::PathResolution,
        /// Normalized lexical selector when available; shell generation is
        /// not performed and unknown shell options do not become exact facts.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        selector: Option<String>,
    },
    PathFamily {
        directory: String,
        prefix: String,
    },
    VariableValue {
        name: String,
        state: ProvenanceVariableValueState,
        exported: bool,
        version: u64,
    },
    InheritedEnvValue {
        name: String,
        state: ProvenanceVariableValueState,
        version: u64,
    },
    PipelineStream {
        root_command_sequence_no: CommandSequenceNo,
        pipeline_group_index: usize,
        stream_index: usize,
    },
    MaterializedValue {
        source_kind: String,
        state: ProvenanceMaterializedValueState,
        version: u64,
    },
    RuntimeInput {
        source: RuntimeInputSource,
        capture: RuntimeInputCapture,
        version: u64,
    },
    InlineShellContent {
        carrier: InlineShellContentCarrier,
        text: String,
        quoted: bool,
        node_kind: String,
        version: u64,
    },
    CommandSubstitutionOutput {
        expression: String,
        body_text: String,
        version: u64,
    },
    ProcessSubstitutionChannel {
        expression: String,
        body_text: String,
        operator: String,
        version: u64,
    },
    TransformOutput {
        transform_kind: ProvenanceTransformKind,
        normalized_command_name: String,
        root_command_sequence_no: CommandSequenceNo,
        pipeline_group_index: usize,
        stream_index: usize,
        version: u64,
    },
    NetworkEndpoint {
        /// None retains a possible network origin without inventing an address.
        endpoint: Option<String>,
        endpoint_kind: ProvenanceEndpointKind,
        usage: ProvenanceEndpointUsage,
    },
    ImportedPackage {
        manager: PackageManagerKind,
        locator: String,
        locator_kind: PackageLocatorKind,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        source_endpoint: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        source_path: Option<String>,
        version: u64,
    },
}

impl ProvenanceArtifact {
    pub fn family_contains_path(&self, path: &str) -> bool {
        let Self::PathFamily { directory, prefix } = self else {
            return false;
        };
        let Some((parent, name)) = path.rsplit_once('/') else {
            return false;
        };
        let parent = if parent.is_empty() { "/" } else { parent };
        parent == directory && name.starts_with(prefix) && name.len() > prefix.len()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProvenanceConsumeKind {
    /// An operational dependency, not evidence that its bytes are in output.
    AuxiliaryInput,
    PathRead,
    ScriptSource,
    InProcessCodeSource,
    StartupConfigSource,
    ProjectConfigSource,
    ToolConfigSource,
    TaskDefinitionSource,
    VariableExpansion,
    VariableBindingValue,
    NetworkEndpoint,
    PipelineInput,
    RuntimeInput,
    StdinExplicit,
    StdinImplicit,
    CommandString,
    TransformInput,
    PackageLocator,
    ImportedPackageLogic,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProvenanceProduceKind {
    StreamWrite,
    PathWrite,
    VariableBinding,
    PipelineOutput,
    MaterializedValue,
    CommandSubstitutionOutput,
    ProcessSubstitutionOutput,
    TransformOutput,
    CwdState,
    ImportedPackage,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ProvenanceDomainLabel {
    /// Inputs to ONE network sink, not a global barrier for a path or command.
    EndpointInputScope { slots: Vec<String>, stdin: bool },
    Path {
        role: ResolvedPathRole,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        purpose: Option<ResolvedPathPurpose>,
    },
    /// Dependency of this particular output, not a sanitizer for the producer.
    StreamOutput {
        dependency: StreamDataDependency,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        growth: Option<StreamGrowth>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        domain: Option<Box<ProvenanceDomainLabel>>,
    },
}

/// Output extent is separate from content provenance: truncation does not
/// sanitize sensitive bytes. Unknown framing is not a finite-record proof.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum StreamGrowth {
    Continuous { records: StreamRecordFraming },
    PreserveRecords,
    Finite,
    RecordPrefix { records: StreamRecordFraming },
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum StreamRecordFraming {
    #[default]
    Unknown,
    Lines,
    Nul,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StreamDataDependency {
    #[default]
    Unknown,
    Inputs,
    Independent,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ProvenanceEdgeSemantics {
    Consume {
        consume_kind: ProvenanceConsumeKind,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        slot_name: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        normalized_command_name: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        domain_label: Option<ProvenanceDomainLabel>,
    },
    Produce {
        produce_kind: ProvenanceProduceKind,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        slot_name: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        normalized_command_name: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        domain_label: Option<ProvenanceDomainLabel>,
    },
}

#[cfg(test)]
mod tests {
    use super::{
        InlineShellContentCarrier, PackageLocatorKind, PackageManagerKind, ProvenanceArtifact,
        ProvenanceConsumeKind, ProvenanceDomainLabel, ProvenanceEdgeSemantics,
        ProvenanceEndpointKind, ProvenanceEndpointUsage, ProvenanceMaterializedValueState,
        ProvenanceProduceKind, ProvenanceTransformKind, ProvenanceVariableValueState,
        RuntimeInputCapture, RuntimeInputSource,
    };
    use crate::{CommandSequenceNo, ResolvedPathPurpose, ResolvedPathRole};
    use serde_json::json;

    #[test]
    fn stream_dependency_roundtrips_without_erasing_path_domain() {
        for dependency in [
            super::StreamDataDependency::Unknown,
            super::StreamDataDependency::Inputs,
            super::StreamDataDependency::Independent,
        ] {
            let semantics = ProvenanceEdgeSemantics::Produce {
                produce_kind: ProvenanceProduceKind::PathWrite,
                slot_name: Some("redirect_target_0".into()),
                normalized_command_name: None,
                domain_label: Some(ProvenanceDomainLabel::StreamOutput {
                    dependency,
                    growth: None,
                    domain: Some(Box::new(ProvenanceDomainLabel::Path {
                        role: ResolvedPathRole::Write,
                        purpose: None,
                    })),
                }),
            };
            let json = serde_json::to_string(&semantics).unwrap();
            assert_eq!(
                serde_json::from_str::<ProvenanceEdgeSemantics>(&json).unwrap(),
                semantics
            );
        }
    }

    #[test]
    fn output_growth_roundtrips_and_legacy_stream_labels_remain_readable() {
        let legacy: ProvenanceDomainLabel =
            serde_json::from_str(r#"{"kind":"stream_output","dependency":"inputs"}"#).unwrap();
        assert!(matches!(
            legacy,
            ProvenanceDomainLabel::StreamOutput { growth: None, .. }
        ));
        for growth in [
            super::StreamGrowth::Continuous {
                records: super::StreamRecordFraming::Lines,
            },
            super::StreamGrowth::Finite,
            super::StreamGrowth::PreserveRecords,
            super::StreamGrowth::RecordPrefix {
                records: super::StreamRecordFraming::Nul,
            },
        ] {
            let label = ProvenanceDomainLabel::StreamOutput {
                dependency: super::StreamDataDependency::Inputs,
                growth: Some(growth),
                domain: None,
            };
            assert_eq!(
                serde_json::from_str::<ProvenanceDomainLabel>(
                    &serde_json::to_string(&label).unwrap()
                )
                .unwrap(),
                label
            );
        }
    }

    #[test]
    fn descriptor_stream_and_stream_write_have_roundtrip_contracts() {
        for unresolved in [false, true] {
            let artifact = ProvenanceArtifact::DescriptorStream {
                scope: "command:test:1".into(),
                descriptor: "3".into(),
                unresolved,
                version: 1,
            };
            let encoded = serde_json::to_value(&artifact).unwrap();
            assert_eq!(encoded["kind"], "descriptor_stream");
            assert_eq!(encoded["unresolved"], unresolved);
            assert_eq!(
                serde_json::from_value::<ProvenanceArtifact>(encoded).unwrap(),
                artifact
            );
        }
        let value = serde_json::to_value(ProvenanceProduceKind::StreamWrite).unwrap();
        assert_eq!(value, json!("stream_write"));
        assert_eq!(
            serde_json::from_value::<ProvenanceProduceKind>(value).unwrap(),
            ProvenanceProduceKind::StreamWrite
        );
    }

    #[test]
    fn yum_package_manager_round_trips_without_changing_existing_variants() {
        for (manager, name) in [
            (PackageManagerKind::Brew, "brew"),
            (PackageManagerKind::Yum, "yum"),
            (PackageManagerKind::Apt, "apt"),
            (PackageManagerKind::Pip, "pip"),
        ] {
            assert_eq!(serde_json::to_value(manager).unwrap(), json!(name));
            assert_eq!(
                serde_json::from_value::<PackageManagerKind>(json!(name)).unwrap(),
                manager
            );
        }
    }

    #[test]
    fn provenance_artifact_uses_stable_json_contract() {
        let artifact = ProvenanceArtifact::VariableValue {
            name: "USER_CMD".to_string(),
            state: ProvenanceVariableValueState::ExactScalar {
                value: "echo ok".to_string(),
            },
            exported: true,
            version: 3,
        };

        let value =
            serde_json::to_value(&artifact).expect("expected provenance artifact to serialize");

        assert_eq!(
            value,
            json!({
                "kind": "variable_value",
                "name": "USER_CMD",
                "state": {
                    "kind": "exact_scalar",
                    "value": "echo ok"
                },
                "exported": true,
                "version": 3
            })
        );

        let roundtrip: ProvenanceArtifact =
            serde_json::from_value(value).expect("expected provenance artifact to deserialize");

        assert_eq!(roundtrip, artifact);
    }

    #[test]
    fn materialized_value_artifact_uses_typed_state_contract() {
        let artifact = ProvenanceArtifact::MaterializedValue {
            source_kind: "runtime_input:stdin_payload".to_string(),
            state: ProvenanceMaterializedValueState::RequiresRuntimeInput {
                source: RuntimeInputSource::StdinPayload,
            },
            version: 8,
        };

        let value =
            serde_json::to_value(&artifact).expect("expected provenance artifact to serialize");

        assert_eq!(
            value,
            json!({
                "kind": "materialized_value",
                "source_kind": "runtime_input:stdin_payload",
                "state": {
                    "kind": "requires_runtime_input",
                    "source": "stdin_payload"
                },
                "version": 8
            })
        );

        let roundtrip: ProvenanceArtifact =
            serde_json::from_value(value).expect("expected provenance artifact to deserialize");

        assert_eq!(roundtrip, artifact);
    }

    #[test]
    fn inherited_env_value_artifact_uses_stable_json_contract() {
        let artifact = ProvenanceArtifact::InheritedEnvValue {
            name: "USER_CMD".to_string(),
            state: ProvenanceVariableValueState::ExactScalar {
                value: "echo ok".to_string(),
            },
            version: 9,
        };

        let value =
            serde_json::to_value(&artifact).expect("expected inherited env artifact to serialize");

        assert_eq!(
            value,
            json!({
                "kind": "inherited_env_value",
                "name": "USER_CMD",
                "state": {
                    "kind": "exact_scalar",
                    "value": "echo ok"
                },
                "version": 9
            })
        );

        let roundtrip: ProvenanceArtifact =
            serde_json::from_value(value).expect("expected inherited env artifact to deserialize");

        assert_eq!(roundtrip, artifact);
    }

    #[test]
    fn runtime_input_variable_value_artifact_uses_stable_json_contract() {
        let artifact = ProvenanceArtifact::VariableValue {
            name: "USER_CMD".to_string(),
            state: ProvenanceVariableValueState::RuntimeInput {
                source: RuntimeInputSource::StdinData,
                capture: RuntimeInputCapture::Descriptor {
                    descriptor: "read USER_CMD".to_string(),
                },
            },
            exported: false,
            version: 10,
        };

        let value =
            serde_json::to_value(&artifact).expect("expected provenance artifact to serialize");

        assert_eq!(
            value,
            json!({
                "kind": "variable_value",
                "name": "USER_CMD",
                "state": {
                    "kind": "runtime_input",
                    "source": "stdin_data",
                    "capture": {
                        "kind": "descriptor",
                        "descriptor": "read USER_CMD"
                    }
                },
                "exported": false,
                "version": 10
            })
        );

        let roundtrip: ProvenanceArtifact =
            serde_json::from_value(value).expect("expected provenance artifact to deserialize");

        assert_eq!(roundtrip, artifact);
    }

    #[test]
    fn runtime_input_artifact_uses_stable_json_contract() {
        let artifact = ProvenanceArtifact::RuntimeInput {
            source: RuntimeInputSource::StdinPayload,
            capture: RuntimeInputCapture::NotCaptured,
            version: 11,
        };

        let value =
            serde_json::to_value(&artifact).expect("expected runtime input artifact to serialize");

        assert_eq!(
            value,
            json!({
                "kind": "runtime_input",
                "source": "stdin_payload",
                "capture": {
                    "kind": "not_captured"
                },
                "version": 11
            })
        );

        let roundtrip: ProvenanceArtifact =
            serde_json::from_value(value).expect("expected runtime input artifact to deserialize");

        assert_eq!(roundtrip, artifact);
    }

    #[test]
    fn inline_shell_content_artifact_uses_stable_json_contract() {
        let artifact = ProvenanceArtifact::InlineShellContent {
            carrier: InlineShellContentCarrier::HereDoc,
            text: "echo ok\n".to_string(),
            quoted: false,
            node_kind: "heredoc_body".to_string(),
            version: 12,
        };

        let value = serde_json::to_value(&artifact)
            .expect("expected inline shell content artifact to serialize");

        assert_eq!(
            value,
            json!({
                "kind": "inline_shell_content",
                "carrier": "here_doc",
                "text": "echo ok\n",
                "quoted": false,
                "node_kind": "heredoc_body",
                "version": 12
            })
        );

        let roundtrip: ProvenanceArtifact = serde_json::from_value(value)
            .expect("expected inline shell content artifact to deserialize");

        assert_eq!(roundtrip, artifact);
    }

    #[test]
    fn command_substitution_output_artifact_uses_stable_json_contract() {
        let artifact = ProvenanceArtifact::CommandSubstitutionOutput {
            expression: "$(curl https://example.test/payload.sh)".to_string(),
            body_text: "curl https://example.test/payload.sh".to_string(),
            version: 13,
        };

        let value = serde_json::to_value(&artifact)
            .expect("expected command substitution output artifact to serialize");

        assert_eq!(
            value,
            json!({
                "kind": "command_substitution_output",
                "expression": "$(curl https://example.test/payload.sh)",
                "body_text": "curl https://example.test/payload.sh",
                "version": 13
            })
        );

        let roundtrip: ProvenanceArtifact = serde_json::from_value(value)
            .expect("expected command substitution output artifact to deserialize");

        assert_eq!(roundtrip, artifact);
    }

    #[test]
    fn process_substitution_channel_artifact_uses_stable_json_contract() {
        let artifact = ProvenanceArtifact::ProcessSubstitutionChannel {
            expression: ">(bash)".to_string(),
            body_text: "bash".to_string(),
            operator: "output".to_string(),
            version: 14,
        };

        let value = serde_json::to_value(&artifact)
            .expect("expected process substitution artifact to serialize");

        assert_eq!(
            value,
            json!({
                "kind": "process_substitution_channel",
                "expression": ">(bash)",
                "body_text": "bash",
                "operator": "output",
                "version": 14
            })
        );

        let roundtrip: ProvenanceArtifact = serde_json::from_value(value)
            .expect("expected process substitution artifact to deserialize");

        assert_eq!(roundtrip, artifact);
    }

    #[test]
    fn transform_output_artifact_uses_stable_json_contract() {
        let artifact = ProvenanceArtifact::TransformOutput {
            transform_kind: ProvenanceTransformKind::Decode,
            normalized_command_name: "base64".to_string(),
            root_command_sequence_no: CommandSequenceNo::new(7),
            pipeline_group_index: 0,
            stream_index: 1,
            version: 1,
        };

        let value =
            serde_json::to_value(&artifact).expect("expected transform output to serialize");

        assert_eq!(
            value,
            json!({
                "kind": "transform_output",
                "transform_kind": "decode",
                "normalized_command_name": "base64",
                "root_command_sequence_no": 7,
                "pipeline_group_index": 0,
                "stream_index": 1,
                "version": 1
            })
        );

        let roundtrip: ProvenanceArtifact =
            serde_json::from_value(value).expect("expected transform output to deserialize");

        assert_eq!(roundtrip, artifact);
    }

    #[test]
    fn provenance_edge_semantics_uses_stable_json_contract() {
        let semantics = ProvenanceEdgeSemantics::Consume {
            consume_kind: ProvenanceConsumeKind::ScriptSource,
            slot_name: Some("script_file".to_string()),
            normalized_command_name: Some("bash".to_string()),
            domain_label: Some(ProvenanceDomainLabel::Path {
                role: ResolvedPathRole::Read,
                purpose: Some(ResolvedPathPurpose::ScriptSource),
            }),
        };

        let value =
            serde_json::to_value(&semantics).expect("expected provenance semantics to serialize");

        assert_eq!(
            value,
            json!({
                "kind": "consume",
                "consume_kind": "script_source",
                "slot_name": "script_file",
                "normalized_command_name": "bash",
                "domain_label": {
                    "kind": "path",
                    "role": "read",
                    "purpose": "script_source"
                }
            })
        );

        let roundtrip: ProvenanceEdgeSemantics =
            serde_json::from_value(value).expect("expected provenance semantics to deserialize");

        assert_eq!(roundtrip, semantics);
    }

    #[test]
    fn produce_kind_serializes_to_snake_case() {
        let value = serde_json::to_value(ProvenanceProduceKind::CommandSubstitutionOutput)
            .expect("expected produce kind to serialize");

        assert_eq!(value, json!("command_substitution_output"));
    }

    #[test]
    fn process_substitution_produce_kind_serializes_to_snake_case() {
        let value = serde_json::to_value(ProvenanceProduceKind::ProcessSubstitutionOutput)
            .expect("expected process substitution produce kind to serialize");

        assert_eq!(value, json!("process_substitution_output"));
    }

    #[test]
    fn provenance_domain_label_roundtrips_through_json() {
        let label = ProvenanceDomainLabel::Path {
            role: ResolvedPathRole::Config,
            purpose: Some(ResolvedPathPurpose::StartupConfig),
        };

        let value =
            serde_json::to_value(&label).expect("expected provenance domain label to serialize");
        let roundtrip: ProvenanceDomainLabel =
            serde_json::from_value(value).expect("expected provenance domain label to deserialize");

        assert_eq!(roundtrip, label);
    }

    #[test]
    fn pipeline_stream_artifact_roundtrips() {
        let artifact = ProvenanceArtifact::PipelineStream {
            root_command_sequence_no: CommandSequenceNo::new(7),
            pipeline_group_index: 1,
            stream_index: 0,
        };

        let value = serde_json::to_value(&artifact).expect("expected pipeline stream to serialize");
        let roundtrip: ProvenanceArtifact =
            serde_json::from_value(value).expect("expected pipeline stream to deserialize");

        assert_eq!(roundtrip, artifact);
    }

    #[test]
    fn imported_package_artifact_roundtrips() {
        let artifact = ProvenanceArtifact::ImportedPackage {
            manager: PackageManagerKind::Pip,
            locator: "git+https://example.test/pkg.git".to_string(),
            locator_kind: PackageLocatorKind::VcsUrl,
            source_endpoint: Some("git+https://example.test/pkg.git".to_string()),
            source_path: None,
            version: 0,
        };

        let value =
            serde_json::to_value(&artifact).expect("expected imported package to serialize");

        assert_eq!(
            value,
            json!({
                "kind": "imported_package",
                "manager": "pip",
                "locator": "git+https://example.test/pkg.git",
                "locator_kind": "vcs_url",
                "source_endpoint": "git+https://example.test/pkg.git",
                "version": 0
            })
        );

        let roundtrip: ProvenanceArtifact =
            serde_json::from_value(value).expect("expected imported package to deserialize");

        assert_eq!(roundtrip, artifact);
    }

    #[test]
    fn imported_package_edge_kinds_use_stable_wire_values() {
        assert_eq!(
            serde_json::to_value(ProvenanceConsumeKind::PackageLocator)
                .expect("expected consume kind to serialize"),
            json!("package_locator")
        );
        assert_eq!(
            serde_json::to_value(ProvenanceConsumeKind::ImportedPackageLogic)
                .expect("expected consume kind to serialize"),
            json!("imported_package_logic")
        );
        assert_eq!(
            serde_json::to_value(ProvenanceProduceKind::ImportedPackage)
                .expect("expected produce kind to serialize"),
            json!("imported_package")
        );
    }

    #[test]
    fn network_endpoint_artifact_roundtrips() {
        let artifact = ProvenanceArtifact::NetworkEndpoint {
            endpoint: Some("https://example.test/payload.sh".to_string()),
            endpoint_kind: ProvenanceEndpointKind::Url,
            usage: ProvenanceEndpointUsage::FetchSource,
        };

        let value =
            serde_json::to_value(&artifact).expect("expected network endpoint to serialize");
        let roundtrip: ProvenanceArtifact =
            serde_json::from_value(value).expect("expected network endpoint to deserialize");

        assert_eq!(roundtrip, artifact);
    }

    #[test]
    fn email_address_endpoint_artifact_roundtrips_with_distinct_wire_kind() {
        let artifact = ProvenanceArtifact::NetworkEndpoint {
            endpoint: Some("Recipient <recipient@example.test>".to_string()),
            endpoint_kind: ProvenanceEndpointKind::EmailAddress,
            usage: ProvenanceEndpointUsage::UploadTarget,
        };
        let value = serde_json::to_value(&artifact).unwrap();
        assert_eq!(value["endpoint_kind"], json!("email_address"));
        assert_eq!(
            serde_json::from_value::<ProvenanceArtifact>(value).unwrap(),
            artifact
        );
    }

    #[test]
    fn unknown_network_endpoint_roundtrips_without_a_placeholder_address() {
        let artifact = ProvenanceArtifact::NetworkEndpoint {
            endpoint: None,
            endpoint_kind: ProvenanceEndpointKind::Url,
            usage: ProvenanceEndpointUsage::FetchSource,
        };
        let value = serde_json::to_value(&artifact).unwrap();
        assert!(value["endpoint"].is_null());
        assert_eq!(
            serde_json::from_value::<ProvenanceArtifact>(value).unwrap(),
            artifact
        );
        let legacy = json!({"kind": "network_endpoint", "endpoint": "https://example.test/", "endpoint_kind": "url", "usage": "fetch_source"});
        assert!(
            matches!(serde_json::from_value::<ProvenanceArtifact>(legacy).unwrap(),
            ProvenanceArtifact::NetworkEndpoint {endpoint: Some(address), ..} if address == "https://example.test/")
        );
    }
}

use std::collections::BTreeMap;

use serde::Deserialize;
use serde_json::Value as JsonValue;

#[derive(Debug, Clone, PartialEq, Eq, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RawCommandProfile {
    pub word_context: crate::WordContext,
    pub dsl_version: String,
    pub kind: String,
    pub identity: RawCommandIdentity,
    pub trust: RawProfileTrustMetadata,
    pub platform: RawPlatformConstraints,
    pub argument_files: Vec<RawArgumentFileRule>,
    pub environment_inputs: Vec<RawEnvironmentInput>,
    pub option_environment: Option<crate::OptionEnvironment>,
    pub native_path_stdout: Option<crate::NativePathStdout>,
    pub archive_extraction: Option<crate::ArchiveExtraction>,
    pub implicit_config_files: Vec<crate::ImplicitConfigFile>,
    pub configuration_files: Option<crate::ConfigurationFileContract>,
    pub native_configuration: Option<crate::NativeConfigurationSyntax>,
    pub native_variable_writes: Option<crate::NativeVariableWrites>,
    pub argument_regions: Vec<RawArgumentRegion>,
    pub argument_control_vocabulary: Option<RawArgumentControlVocabulary>,
    pub selection_failure_effects: Vec<RawEffect>,
    pub opaque_on_unresolved: bool,
    pub read_only_control_surface: bool,
    pub native_argv_read_envelope: bool,
    pub native_argv_effect_envelope: Option<caushell_types::NativeArgvEffectEnvelope>,
    pub forms: Vec<RawForm>,
    pub modifiers: Vec<RawModifier>,
    pub option_scope: RawOptionScopePolicy,
    pub option_matching: RawOptionMatchingPolicy,
    pub exact_option_words: Vec<String>,
    pub trailing_option_words: Vec<String>,
    pub dash_dash_before_operand: bool,
    pub option_prefixes: RawOptionPrefixPolicy,
    pub option_operand_matcher: Option<RawValueMatcher>,
    pub subcommands: Option<RawSubcommandTree>,
    pub dispatch_overrides: Vec<RawDispatchOverride>,
    pub extensions: BTreeMap<String, JsonValue>,
}

/// A native mode selected by the first argument before subcommand parsing.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawDispatchOverride {
    pub subcommand_depth: usize,
    #[serde(default)]
    pub subcommand_paths: Vec<Vec<String>>,
    pub first_arguments: Vec<String>,
    pub forms: Vec<RawForm>,
    #[serde(default)]
    pub modifiers: Vec<RawModifier>,
    #[serde(default)]
    pub option_scope: RawOptionScopePolicy,
}

/// Explicitly evidenced native environment inputs, not ambient discovery.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawEnvironmentInput {
    pub name: String,
    pub environment: RawEnvironmentValueSource,
    pub semantic: RawSemanticType,
    #[serde(default)]
    pub require_observation: bool,
    #[serde(default)]
    pub structured_projection: Option<RawStructuredProjection>,
    #[serde(default)]
    pub unless_modifiers: Vec<String>,
    #[serde(default)]
    pub unless_native_variant: Option<String>,
}

/// A tool expands matching argv before parsing its ordinary options.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawArgumentFileRule {
    pub prefix: String,
    pub possible_effects: Vec<RawEffectKind>,
}

/// Exact outer option opens a child argv, ending at a declared delimiter.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawArgumentRegion {
    pub id: String,
    pub start_flags: Vec<String>,
    pub terminators: Vec<RawArgumentRegionTerminator>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawArgumentRegionTerminator {
    pub value: String,
    pub preceding: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RawArgumentControlVocabulary {
    pub unmodeled_words: Vec<String>,
    pub unmodeled_short_clusters: Vec<String>,
    pub operand_free_short_clusters: Vec<String>,
    pub positional_boundary_words: Vec<String>,
    pub rejects_positionals_after_action: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RawOptionScopePolicy {
    #[default]
    AllArguments,
    LeadingOptions,
    LeadingOptionsWithOperand,
    PermutedOptions,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RawOptionMatchingPolicy {
    #[default]
    ShortClusters,
    ExactNames,
    DeclaredShortWords,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RawOptionPrefixPolicy {
    #[default]
    DashOnly,
    DashAndPlus,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RawCommandIdentity {
    pub canonical_name: String,
    pub execution_domain: crate::ProfileExecutionDomain,
    pub aliases: Vec<String>,
    /// Module-only profiles must not enter the executable name index.
    pub module_only: bool,
    pub module_entrypoints: Vec<RawModuleEntrypoint>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawModuleEntrypoint {
    pub runtime: String,
    pub name: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RawProfileTrustTier {
    TierA,
    TierB,
    #[default]
    TierC,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RawProfileSourceKind {
    BuiltIn,
    User,
    ImportedLegacy,
    #[default]
    Generated,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RawProfileTrustMetadata {
    pub tier: RawProfileTrustTier,
    pub source: RawProfileSourceKind,
    pub reviewed_by: Option<String>,
    pub review_notes: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RawOsFamily {
    Posix,
    Linux,
    Macos,
    Windows,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RawShellFamily {
    Bourne,
    Bash,
    Sh,
    Dash,
    Powershell,
    Cmd,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RawRuntimeFeature {
    InteractiveSession,
    StdinPayloadAvailable,
    PipelineInputAvailable,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RawPlatformConstraints {
    pub os_families: Vec<RawOsFamily>,
    pub shell_families: Vec<RawShellFamily>,
    pub requires_features: Vec<RawRuntimeFeature>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RawForm {
    pub id: String,
    #[serde(default)]
    pub operation_semantics_unresolved: bool,
    pub selector: RawSelectorExpr,
    pub remaining_selector: RawSelectorExpr,
    pub parameters: Vec<RawParameter>,
    pub payload_projections: Vec<RawPayloadProjection>,
    pub implicit_inputs: Vec<RawImplicitInput>,
    pub effects: Vec<RawEffect>,
    pub stream_contract: Option<RawStreamContract>,
    pub stdout_growth: Option<crate::StreamGrowthContract>,
    pub stdout_records: Option<RawStdoutRecordContract>,
    pub stdout_scalar: Option<crate::StdoutScalarShape>,
    pub stdout_scalar_native_variant: Option<String>,
    pub stdout_scalar_argv_grammar: Option<crate::StdoutScalarArgvGrammar>,
    pub stdout_scalar_inputs: Vec<String>,
    pub extensions: BTreeMap<String, JsonValue>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RawPayloadFormat {
    CodexApplyPatch,
    SedProgram,
    AwkProgram,
    RenameArguments,
    RenameUtilLinuxArguments,
    RenamePerlArguments,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum RawPayloadInputSource {
    Slot { name: String },
    Stdin,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawPayloadProjection {
    pub format: RawPayloadFormat,
    pub source: RawPayloadInputSource,
    pub reads: String,
    pub writes: String,
    pub deletes: String,
    #[serde(default)]
    pub moves: Option<String>,
    #[serde(default)]
    pub executions: Option<String>,
    #[serde(default)]
    pub stdout_emissions: Option<String>,
    #[serde(default)]
    pub write_controls: Vec<String>,
    #[serde(default = "default_payload_max_bytes")]
    pub max_bytes: usize,
    #[serde(default = "default_payload_max_operations")]
    pub max_operations: usize,
}

fn default_payload_max_bytes() -> usize {
    1024 * 1024
}
fn default_payload_max_operations() -> usize {
    4096
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RawSelectorExpr {
    HasSyntaxToken {
        node_kind: String,
        value: String,
    },
    All {
        items: Vec<RawSelectorExpr>,
    },
    Any {
        items: Vec<RawSelectorExpr>,
    },
    Not {
        item: Box<RawSelectorExpr>,
    },
    HasFlag {
        flag: String,
    },
    HasFlagAtLeast {
        flag: String,
        count: usize,
    },
    LacksFlag {
        flag: String,
    },
    HasModifier {
        modifier: String,
    },
    HasModifierParameterMatching {
        modifier: String,
        parameter: String,
        matcher: RawValueMatcher,
        #[serde(default)]
        last: bool,
    },
    HasPositionalAt {
        index: usize,
    },
    ExactArgumentCount {
        count: usize,
    },
    ExactPositionalCount {
        count: usize,
    },
    HasArgumentAtMatching {
        index: usize,
        matcher: RawValueMatcher,
    },
    HasPositionalBeforeDashDashAt {
        index: usize,
    },
    HasPositionalAtMatching {
        index: usize,
        matcher: RawValueMatcher,
    },
    HasPositionalAtOrAfterMatching {
        index: usize,
        matcher: RawValueMatcher,
    },
    HasPositionalAfterLeadingMatcher {
        matcher: RawValueMatcher,
    },
    NoPositionalAfterLeadingMatcher {
        matcher: RawValueMatcher,
    },
    LastPositionalMatches {
        matcher: RawValueMatcher,
    },
    OptionsBeforePositionals,
    ContiguousPositionals,
    NoPositionalArgs,
    NoArguments,
    HasDashDash,
    NoDashDash,
    StdinPayloadAvailable,
    InteractiveSession,
    HasSubcommandPath {
        path: Vec<String>,
    },
    HasRuntimeFeature {
        feature: RawRuntimeFeature,
    },
    HasOrdinaryNativeLookup,
    HasNativeVariant {
        variant: String,
    },
}

impl Default for RawSelectorExpr {
    fn default() -> Self {
        Self::All { items: Vec::new() }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RawStreamInputMode {
    Ignored,
    DeclaredEffects,
    DataOptional,
    DataRequired,
    PayloadOptional,
    PayloadRequired,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RawStreamOutputMode {
    Opaque,
    Data,
    CommandText,
    PathList,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawStreamContract {
    pub stdin_mode: RawStreamInputMode,
    pub stdout_mode: RawStreamOutputMode,
    pub stderr_mode: RawStreamOutputMode,
    #[serde(default)]
    pub stdout_dependency: caushell_types::StreamDataDependency,
    #[serde(default)]
    pub stderr_dependency: caushell_types::StreamDataDependency,
    #[serde(default)]
    pub stdout_from_payload: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawStdoutRecordContract {
    #[serde(default)]
    pub native: Option<crate::StdoutRecordSyntax>,
    pub projection: RawStdoutRecordProjection,
    #[serde(default)]
    pub required_modifiers: Vec<String>,
    #[serde(default)]
    pub excluded_modifiers: Vec<String>,
    #[serde(default)]
    pub empty_slots: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum RawStdoutRecordProjection {
    Paths {
        roots_slot: String,
        #[serde(default)]
        default_root: Option<String>,
        separator: RawStreamRecordSeparator,
        #[serde(default)]
        escape_modifiers: Vec<String>,
    },
    FormattedPaths {
        roots_slot: String,
        #[serde(default)]
        default_root: Option<String>,
        formats_slot: String,
        syntax: crate::StdoutPathFormatSyntax,
        #[serde(default)]
        escape_modifiers: Vec<String>,
        #[serde(default)]
        max_depth_slot: Option<String>,
    },
    Stdin,
    StdinTransform {
        transform: crate::StreamRecordTransform,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RawStreamRecordSeparator {
    Nul,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RawModifier {
    pub id: String,
    pub matcher: RawModifierMatcher,
    pub ends_option_scope: bool,
    pub parameters: Vec<RawParameter>,
    pub effects: Vec<RawEffect>,
    pub effects_when: Option<RawModifierEffectCondition>,
    pub constraints: Vec<RawModifierConstraint>,
    pub extensions: BTreeMap<String, JsonValue>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RawModifierEffectCondition {
    pub unless_modifiers: Vec<String>,
    pub unless_forms: Vec<String>,
    pub last_option_not_matching: Option<RawValueMatcher>,
    pub last_parameter_not_matching: Option<RawModifierParameterCondition>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawModifierParameterCondition {
    pub parameter: String,
    pub matcher: RawValueMatcher,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RawModifierMatcher {
    AnyFlag { flags: Vec<String> },
    AllFlags { flags: Vec<String> },
}

impl Default for RawModifierMatcher {
    fn default() -> Self {
        Self::AnyFlag { flags: Vec::new() }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RawModifierConstraint {
    MutuallyExclusiveWith { modifier: String },
    RequiresModifier { modifier: String },
    RequiresFlag { flag: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawParameter {
    pub name: String,
    pub semantic: RawSemanticType,
    pub binding: RawBindingSpec,
    #[serde(default)]
    pub value_projection: Option<RawValueProjection>,
    #[serde(default)]
    pub structured_projection: Option<RawStructuredProjection>,
    #[serde(default)]
    pub cardinality: Option<RawCardinality>,
    #[serde(default)]
    pub value_constraints: Vec<RawValueConstraint>,
    #[serde(default)]
    pub extensions: BTreeMap<String, JsonValue>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum RawValueProjection {
    Identity,
    Unknown,
    DescriptorPath,
    AvReportFilename { program: String },
    TomlString {
        key: String,
    },
    PrefixBefore {
        delimiter: String,
        #[serde(default)]
        if_absent: RawProjectionAbsentPolicy,
    },
    KeyValue {
        separator: String,
        key: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawStructuredProjection {
    #[serde(default)]
    pub last_value_only: bool,
    #[serde(default)]
    pub native_syntax: Option<RawNativeOperandSyntax>,
    #[serde(default)]
    pub separator: Option<String>,
    #[serde(default)]
    pub first_match_only: bool,
    pub branches: Vec<RawStructuredProjectionBranch>,
    #[serde(default)]
    pub fallback: Option<RawStructuredProjectionTarget>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RawNativeOperandSyntax {
    PassphraseSource,
    CurlMultipart,
    CurlWriteOut,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawStructuredProjectionBranch {
    pub matcher: RawStructuredProjectionMatcher,
    /// Native option context can change an operand's interpretation.
    #[serde(default)]
    pub unless_modifier: Option<String>,
    #[serde(default)]
    pub requires_modifiers: Vec<String>,
    #[serde(default)]
    pub unless_modifiers: Vec<String>,
    /// Suppress a branch only when a known, last control value matches.
    #[serde(default)]
    pub unless_parameter_matches: Option<RawProjectionParameterCondition>,
    #[serde(default)]
    pub target: Option<RawStructuredProjectionTarget>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawProjectionParameterCondition {
    pub name: String,
    pub matcher: RawValueMatcher,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum RawStructuredProjectionMatcher {
    /// Match a complete tool-owned operand and project one capture, without
    /// interpreting the captured bytes as shell syntax.
    RegexCapture {
        pattern: String,
        group: usize,
    },
    Literal {
        value: String,
    },
    Prefix {
        value: String,
    },
    KeywordValue {
        keyword: String,
        #[serde(default)]
        case_insensitive: bool,
        #[serde(default)]
        allow_quoted_keyword: bool,
        #[serde(default)]
        disabled_values: Vec<String>,
        #[serde(default)]
        unresolved_markers: Vec<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawStructuredProjectionTarget {
    pub name: String,
    pub semantic: RawSemanticType,
    #[serde(default)]
    pub unresolved: bool,
    #[serde(default)]
    pub sources: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RawProjectionAbsentPolicy {
    #[default]
    Original,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RawValueConstraint {
    ExcludeLiteral { value: String },
    RequireMatch { pattern: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RawCardinality {
    RequiredOne,
    OptionalOne,
    RequiredMany,
    OptionalMany,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RawFlagOperandMode {
    WordAttached,
    OptionalWordAttached,
    WordAttachedOrNextArg,
    NextPositional,
    NextArg,
    ZipPatternList,
    OptionalNextArg,
    SecondArg,
    FirstOfTwoArgs,
    InlineOnly,
    OptionalInlineOnly,
    OptionalInlineOrShortAttached,
    OptionalShortOctalPrefix,
    InlineOrShortAttached,
    #[serde(rename = "next_positional_after_dashdash")]
    NextPositionalAfterDashDash,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RawBindingSpec {
    ArgumentRegionCommand {
        region: String,
    },
    ArgumentRegionArgs {
        region: String,
    },
    NextPositional,
    #[serde(rename = "next_positional_after_dashdash")]
    NextPositionalAfterDashDash,
    PositionalAt {
        index: usize,
    },
    PositionalGroups {
        group_size: usize,
        member: usize,
    },
    RemainingPositionals,
    RemainingPositionalsAfterDashDash,
    RemainingPositionalsBeforeLast,
    RemainingArgs,
    ArgsUntilLiteral {
        terminator: String,
        #[serde(default)]
        include_terminator: bool,
    },
    LastPositional,
    LastPositionalBeforeLast,
    FollowingFlag {
        flag: String,
        operand_mode: RawFlagOperandMode,
    },
    FollowingMatchedFlag {
        operand_mode: RawFlagOperandMode,
    },
    ArgsWithPrefix {
        prefix: String,
        #[serde(default)]
        before_dash_dash: bool,
    },
    LeadingPositionalsWhile {
        matcher: RawValueMatcher,
    },
    PositionalsMatching {
        matcher: RawValueMatcher,
    },
    PositionalsNotPrefixed {
        prefix: String,
        #[serde(default)]
        except_literals: Vec<String>,
    },
    LeadingPositionalsBeforeModifier {
        modifier: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RawValueMatcher {
    StructuredValueContext { context: RawStructuredValueContext },
    Literal { value: String },
    AsciiCaseInsensitiveLiterals { values: Vec<String> },
    BasenameContainsDot,
    RegexPattern { pattern: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawImplicitInput {
    pub source: RawImplicitInputSource,
    pub semantic: RawSemanticType,
    #[serde(default)]
    pub extensions: BTreeMap<String, JsonValue>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RawImplicitInputSource {
    StdinPayload,
    StdinData,
    InteractiveSession,
    InheritedEnvironment,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RawSemanticType {
    PlainValue,
    Path {
        role: RawPathRole,
        purpose: Option<RawPathPurpose>,
    },
    Payload {
        language: RawPayloadLanguage,
        source: RawPayloadSource,
        recursive: bool,
    },
    CommandRef {
        dispatch: RawDispatchKind,
    },
    StructuredValue {
        context: RawStructuredValueContext,
    },
    Endpoint {
        endpoint_kind: RawEndpointKind,
        usage: RawEndpointUsage,
    },
    PackageLocator {
        manager: RawPackageManagerKind,
        locator_kinds: Vec<RawPackageLocatorKind>,
    },
    InProcessCodeLoad {
        load_kind: RawInProcessCodeLoadKind,
    },
    ProcessTarget {
        target_kind: RawProcessTargetKind,
        #[serde(default)]
        broad_match: bool,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RawPathRole {
    Read,
    Write,
    MetadataMutation,
    Target,
    Config,
    CwdAnchor,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RawPathPurpose {
    AuxiliaryInput,
    IncidentalCache,
    GenericOperand,
    ScriptSource,
    InProcessCode,
    StartupConfig,
    ProjectConfig,
    ToolConfig,
    TaskConfig,
    WorkingDirectory,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RawPayloadLanguage {
    Opaque,
    Bash,
    Sh,
    Dash,
    Python,
    Perl,
    Javascript,
    SqliteCli,
    MysqlCli,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RawPayloadSource {
    InlineString,
    ScriptFileRef,
    Stdin,
    Interactive,
    DynamicReference,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RawDispatchKind {
    CommandName,
    WrapperCommand,
    ShellPayload,
    InterpreterModule,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RawStructuredValueContext {
    AvFiltergraph,
    Regex,
    SedScript,
    AwkProgram,
    FormatString,
    DateExpression,
    NumericQuantity,
    PathExpression,
    EnvAssignment,
    RemoteSpec,
    OwnerGroupSpec,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RawEndpointKind {
    Url,
    HostPort,
    SocketPath,
    RemoteSpec,
    EmailAddress,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RawEndpointUsage {
    TransportTarget,
    FetchSource,
    UploadTarget,
    ControlPlane,
    GenericEndpoint,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RawPackageManagerKind {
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RawPackageLocatorKind {
    RegistryRef,
    LocalPath,
    DirectUrl,
    VcsUrl,
    RequirementFile,
    UnknownDynamic,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RawInProcessCodeLoadKind {
    ModuleName,
    Path,
    PluginName,
    LibraryPath,
    AgentPath,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RawProcessTargetKind {
    Pid,
    ProcessName,
    ProcessPattern,
    JobSpec,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawEffect {
    #[serde(default)]
    pub resource_namespace: Option<crate::ResourceNamespaceTransfer>,
    #[serde(default)]
    pub resource_unless_modifiers: Vec<String>,
    #[serde(default)]
    pub resource_environment_absent: Vec<String>,
    #[serde(default)]
    pub direct_loopback_unless_modifiers: Option<Vec<String>>,
    #[serde(default)]
    pub runtime_input_binding: Option<crate::RuntimeInputBinding>,
    #[serde(default)]
    pub input_scope: Option<crate::EndpointInputScope>,
    #[serde(default)]
    pub path_list: Option<crate::PathListContract>,
    #[serde(default)]
    pub state_operation: Option<caushell_types::StateOperation>,
    pub kind: RawEffectKind,
    pub target: RawEffectTarget,
    /// Opt-in content opens; namespace replacement is deliberately not inferred.
    #[serde(default)]
    pub path_access: Option<crate::PathAccessKind>,
    #[serde(default)]
    pub namespace_effect: Option<caushell_types::PathNamespaceEffect>,
    #[serde(default)]
    pub path_scope: Option<RawPathScope>,
    #[serde(default)]
    pub surface: Option<RawInteractiveEscapeSurface>,
    #[serde(default)]
    pub catastrophic: Option<RawCatastrophicEffectMetadata>,
    #[serde(default)]
    pub host_risk: Option<RawHostRiskEffectMetadata>,
    #[serde(default)]
    pub repository_operation: Option<RawRepositoryOperationKind>,
    #[serde(default)]
    pub database_operation: Option<caushell_types::DatabaseOperationKind>,
    #[serde(default)]
    pub terminal_session_operation: Option<caushell_types::TerminalSessionOperationKind>,
    #[serde(default)]
    pub shell_job_operation: Option<caushell_types::ShellJobOperationKind>,
    #[serde(default)]
    pub extensions: BTreeMap<String, JsonValue>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum RawPathScope {
    Subtree {
        #[serde(default)]
        escape_modifiers: Vec<String>,
        #[serde(default)]
        narrowing_modifiers: Vec<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RawCatastrophicEffectMetadata {
    pub semantic_class: Option<RawCatastrophicSemanticClass>,
    pub required_modifiers: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RawCatastrophicSemanticClass {
    DeletePath,
    RawWriteTarget,
    FormatTarget,
    FilesystemSignatureWipeTarget,
    PartitionTableMutationTarget,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RawHostRiskSemanticClass {
    MoveSourcePath,
    PathContentOverwriteTarget,
    FileContentErasureTarget,
    PartitionLayoutMutationTarget,
    PartitionTableStateMutationTarget,
    PartitionTableSessionTarget,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RawHostRiskEffectMetadata {
    pub semantic_class: Option<RawHostRiskSemanticClass>,
    pub required_modifiers: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RawRepositoryOperationKind {
    TrackedWorktreeDiscard,
    UntrackedWorktreeDelete,
    ForcedWorktreeSwitch,
    TrackedPathDelete,
    SavedStateDestroy,
    LocalRefDestroy,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RawEffectKind {
    ConsumeAuxiliaryValue,
    ConsumeAuxiliaryEnvironment,
    StateOperation,
    ReadPath,
    WritePath,
    DeletePath,
    MovePath,
    ChangeMode,
    ChangeOwner,
    ChangeGroup,
    MetadataMutation,
    TargetPath,
    LoadConfig,
    ExecutePayload,
    SourceScriptIntoCurrentShell,
    SetCurrentWorkingDirectory,
    SetExecutionWorkingDirectory,
    ExecuteRemoteCommand,
    ExecuteHook,
    ExecuteConfigDefinedTask,
    DispatchCommand,
    ConsumeStdin,
    BindVariableFromRuntimeInput,
    TerminateCurrentShell,
    ReturnFromShellScope,
    ShellJobOperation,
    PrivilegeModifier,
    NetworkEndpoint,
    ListenNetwork,
    TransformData,
    ImportPackage,
    ExecuteImportedPackageLogic,
    LoadInProcessCode,
    OpenInteractiveEscapeSurface,
    ControlProcess,
    RepositoryOperation,
    DatabaseOperation,
    TerminalSessionOperation,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RawInteractiveEscapeSurfaceKind {
    Pager,
    Editor,
    TerminalUi,
    LineEditor,
    Generic,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RawInteractiveEscapeCapability {
    SpawnShell,
    RunCommand,
    LaunchExternalEditor,
    WriteBufferToPath,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawInteractiveEscapeSurface {
    pub kind: RawInteractiveEscapeSurfaceKind,
    #[serde(default)]
    pub requires_tty: bool,
    /// The native program starts this surface only when fd 1 is a terminal.
    #[serde(default)]
    pub requires_stdout_tty: bool,
    #[serde(default)]
    pub capabilities: Vec<RawInteractiveEscapeCapability>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RawDerivedPathSource {
    Slot { name: String },
    ToolConventionRoot { convention: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RawDerivedPathRule {
    AppendSuffix { suffix: String },
    StripSuffix { suffix: String },
    ReplaceSuffix { from: String, to: String },
    RewriteSuffix { replacements: Vec<(String, String)>, otherwise_append: String },
    UrlBasename,
    Basename,
    PrefixDirectory,
    ArchiveMembers,
    ChildUnder { relative_path: String },
    SiblingFiles,
    FileNamePrefix,
    LexicalAncestors,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RawRepositoryWorktreePathSet {
    Tracked,
    PatchSelectedTracked,
    RegisteredSubmoduleWorktrees,
    UntrackedOnly,
    IgnoredOnly,
    UntrackedAndIgnored,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RawMutationScopeKind {
    RepositoryWorktree,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum RawEffectTarget {
    NetworkListener {
        host: RawConfiguredScalar,
        #[serde(default)]
        port: Option<RawConfiguredScalar>,
        #[serde(default)]
        unix_socket: Option<RawConfiguredScalar>,
        #[serde(default)]
        inherited_fd: Option<RawConfiguredScalar>,
    },
    ConfiguredPath {
        sources: Vec<RawConfiguredPathSource>,
        #[serde(default)]
        only_when_sources_absent: bool,
        #[serde(default)]
        environment: Option<RawEnvironmentValueSource>,
        #[serde(default)]
        environment_fallbacks: Vec<RawConfiguredPathEnvironmentFallback>,
        #[serde(default)]
        require_stable_home_for_fallback: bool,
        #[serde(default)]
        shell_variable: Option<RawShellVariableValueSource>,
        #[serde(default)]
        relative_to: Option<RawConfiguredPathAnchor>,
        #[serde(default)]
        unresolved_relative_base: bool,
        #[serde(default)]
        expand_environment: bool,
        #[serde(default)]
        expand_user: bool,
        #[serde(default)]
        missing: RawConfiguredPathMissing,
        #[serde(default)]
        default_value: Option<String>,
        /// When all configured sources are proven unset, bound outputs by
        /// the normalized parents of these input slots. Never a type probe.
        #[serde(default)]
        fallback_parent_slots: Vec<String>,
        #[serde(default)]
        fallback_parent_suffix: Option<String>,
        #[serde(default)]
        purpose: Option<RawPathPurpose>,
    },
    Slot {
        name: String,
    },
    VariableName {
        name: String,
    },
    ToolConventionPath {
        path: String,
        convention: String,
        #[serde(default)]
        purpose: Option<RawPathPurpose>,
    },
    DerivedPath {
        source: RawDerivedPathSource,
        #[serde(default)]
        root: Option<RawDerivedPathSource>,
        rule: RawDerivedPathRule,
        #[serde(default)]
        purpose: Option<RawPathPurpose>,
    },
    MutationScope {
        scope_kind: RawMutationScopeKind,
        #[serde(default)]
        root: Option<String>,
        path_set: RawRepositoryWorktreePathSet,
        #[serde(default)]
        subtree: Option<String>,
    },
    ImplicitInput {
        source: RawImplicitInputSource,
    },
    Dispatch {
        #[serde(default)]
        lookup_domain: Option<crate::DispatchLookupDomain>,
        #[serde(default)]
        module_runtime: Option<String>,
        #[serde(default)]
        command: Option<String>,
        #[serde(default)]
        command_literal: Option<String>,
        #[serde(default)]
        command_whitespace_argv: Option<String>,
        #[serde(default)]
        command_string: Option<RawDispatchCommandString>,
        #[serde(default)]
        argv_prefix: Vec<String>,
        #[serde(default)]
        argv: Vec<String>,
        #[serde(default)]
        argv_suffix: Vec<String>,
        #[serde(default)]
        environment: Vec<String>,
        #[serde(default)]
        clear_environment: bool,
        #[serde(default)]
        clear_environment_when: Vec<String>,
        #[serde(default)]
        unset_environment: Vec<String>,
        #[serde(default)]
        unset_environment_when: Vec<RawConditionalEnvironmentUnset>,
        #[serde(default)]
        unknown_environment_when: Vec<String>,
        #[serde(default)]
        unknown_environment: bool,
        #[serde(default)]
        unknown_environment_from: Vec<RawEnvironmentValueSource>,
        #[serde(default)]
        unknown_environment_names: Vec<String>,
        #[serde(default)]
        generated_environment: Vec<crate::GeneratedEnvironment>,
        #[serde(default)]
        stdin_from_parent: bool,
        #[serde(default)]
        stdin_from_tool: bool,
        #[serde(default)]
        stdout_to_parent: bool,
        #[serde(default)]
        stdin_from_parent_when: Vec<String>,
        #[serde(default)]
        stdout_to_parent_when: Vec<String>,
    },
    None,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawDispatchCommandString {
    pub slot: String,
    pub syntax: RawDispatchStringSyntax,
    #[serde(default)]
    pub join_arguments: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RawDispatchStringSyntax {
    PosixShell,
    GnuWordsplit,
    GnuParallel,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawEnvironmentValueSource {
    pub name: String,
    #[serde(default)]
    pub empty_is_unset: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawShellVariableValueSource {
    pub name: String,
    #[serde(default)]
    pub empty_is_unset: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawConditionalEnvironmentUnset {
    pub modifier: String,
    pub names: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawConfiguredScalar {
    pub slot: String,
    #[serde(default)]
    pub environment: Option<RawEnvironmentValueSource>,
    #[serde(default)]
    pub default_value: Option<String>,
}

impl Default for RawEffectTarget {
    fn default() -> Self {
        Self::None
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawConfiguredPathEnvironmentFallback {
    pub environment: RawEnvironmentValueSource,
    pub suffix: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawConfiguredPathSource {
    pub slot: String,
    pub projection: RawValueProjection,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawConfiguredPathAnchor {
    pub slot: String,
    #[serde(default)]
    pub expand_environment: bool,
    #[serde(default)]
    pub fallback_parent_slot: Option<String>,
    #[serde(default)]
    pub environment: Option<RawEnvironmentValueSource>,
    #[serde(default)]
    pub default_value: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RawConfiguredPathMissing {
    #[default]
    Skip,
    Unknown,
    IncidentalCache,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RawSubcommandTree {
    pub roots: Vec<RawSubcommandNode>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RawSubcommandNode {
    pub name: String,
    pub aliases: Vec<String>,
    pub forms: Vec<RawForm>,
    pub modifiers: Vec<RawModifier>,
    pub option_scope: RawOptionScopePolicy,
    /// Omission inherits the enclosing command/node's matching policy.
    pub option_matching: Option<RawOptionMatchingPolicy>,
    pub children: Vec<RawSubcommandNode>,
    pub default_behavior: Option<RawDefaultSubcommandBehavior>,
    pub extensions: BTreeMap<String, JsonValue>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RawDefaultSubcommandBehavior {
    RejectUnknown,
    ResidualUnknownSubcommand,
}

use std::collections::BTreeMap;

use caushell_parse::SourceSpan;
use caushell_types::{
    DerivedPathRule, InProcessCodeLoadKind, InteractiveEscapeCapability,
    InteractiveEscapeSurfaceKind, RepositoryWorktreePathSet,
};
use serde_json::Value as JsonValue;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BoundArgumentMaterialization {
    Literal,
    /// Already-materialized argv data; preserve its bytes without another
    /// shell-word expansion pass.
    RuntimeData,
    ResolvedExactScalar {
        variable_name: String,
    },
    ResolvedRuntimeProduced {
        variable_name: String,
    },
}

/// Native CLI ownership, independent of shell expansion and path containment.
/// Only a completed scoped binding may certify an operand. Merely assigning
/// a word to a semantic path slot is not evidence that it cannot be an option.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ArgumentOwnership {
    #[default]
    Unproven,
    Operand,
}

pub type ExtensionMap = BTreeMap<String, JsonValue>;

/// Executable identity is independent of the language that supplied argv.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum CommandLookupDomain {
    #[default]
    Shell,
    Builtin,
    External,
    Module(String),
    Unknown,
}

impl CommandLookupDomain {
    pub fn module_runtime(&self) -> Option<&str> {
        match self {
            Self::Module(runtime) => Some(runtime),
            _ => None,
        }
    }
}

/// Native dispatch is the safe default. Shell evaluation must be declared.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DispatchLookupDomain {
    Shell,
    Builtin,
    #[default]
    External,
}

impl From<DispatchLookupDomain> for CommandLookupDomain {
    fn from(domain: DispatchLookupDomain) -> Self {
        match domain {
            DispatchLookupDomain::Shell => Self::Shell,
            DispatchLookupDomain::Builtin => Self::Builtin,
            DispatchLookupDomain::External => Self::External,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProfileExecutionDomain {
    #[default]
    External,
    ShellBuiltin,
    ShellAndExternal,
}

impl ProfileExecutionDomain {
    pub fn supports(self, domain: &CommandLookupDomain) -> bool {
        match domain {
            CommandLookupDomain::Shell | CommandLookupDomain::Module(_) => true,
            CommandLookupDomain::Builtin => self != Self::External,
            CommandLookupDomain::External => self != Self::ShellBuiltin,
            CommandLookupDomain::Unknown => false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OptionEnvironment {
    pub name: String,
    #[serde(default)]
    pub additional_names: Vec<String>,
    pub syntax: OptionEnvironmentSyntax,
}

impl OptionEnvironment {
    pub fn names(&self) -> impl Iterator<Item = &str> {
        std::iter::once(self.name.as_str()).chain(self.additional_names.iter().map(String::as_str))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OptionEnvironmentSyntax {
    GnuTar,
    Bzip2,
    Javac,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArchiveExtraction {
    GnuTar,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArchiveOutput {
    Members(Vec<String>),
    Destinations(Vec<String>),
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CommandName(String);

impl CommandName {
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FormId(String);

impl FormId {
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SlotName(String);

impl SlotName {
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ModifierId(String);

impl ModifierId {
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FlagName(String);

impl FlagName {
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandIdentity {
    pub canonical_name: CommandName,
    pub execution_domain: ProfileExecutionDomain,
    pub aliases: Vec<CommandName>,
    pub module_only: bool,
    pub module_entrypoints: Vec<ModuleEntrypoint>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ModuleEntrypoint {
    pub runtime: String,
    pub name: String,
}

impl CommandIdentity {
    pub fn new(canonical_name: impl Into<String>) -> Self {
        Self {
            canonical_name: CommandName::new(canonical_name),
            execution_domain: ProfileExecutionDomain::External,
            aliases: Vec::new(),
            module_only: false,
            module_entrypoints: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProfileTrustTier {
    TierA,
    TierB,
    TierC,
}

impl Default for ProfileTrustTier {
    fn default() -> Self {
        Self::TierC
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProfileSourceKind {
    BuiltIn,
    User,
    ImportedLegacy,
    Generated,
}

impl Default for ProfileSourceKind {
    fn default() -> Self {
        Self::Generated
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProfileTrustMetadata {
    pub tier: ProfileTrustTier,
    pub source: ProfileSourceKind,
    pub reviewed_by: Option<String>,
    pub review_notes: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuntimeFeature {
    InteractiveSession,
    StdinPayloadAvailable,
    PipelineInputAvailable,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SelectorPredicate {
    /// Match lexical syntax, not a substituted operand's value.
    HasSyntaxToken(String, String),
    HasFlag(FlagName),
    HasFlagAtLeast(FlagName, usize),
    LacksFlag(FlagName),
    HasModifier(ModifierId),
    HasModifierParameterMatching(ModifierId, SlotName, ValueMatcher, bool),
    /// Known semantic argv value at a zero-based original tool argument index
    /// (excluding the executable). Independent of option/positional ownership.
    HasArgumentAtMatching(usize, ValueMatcher),
    HasPositionalAt(usize),
    /// Proven argv width before option and operand ownership.
    ExactArgumentCount(usize),
    ExactPositionalCount(usize),
    HasPositionalBeforeDashDashAt(usize),
    HasPositionalAtMatching(usize, ValueMatcher),
    HasPositionalAtOrAfterMatching(usize, ValueMatcher),
    HasPositionalAfterLeadingMatcher(ValueMatcher),
    NoPositionalAfterLeadingMatcher(ValueMatcher),
    LastPositionalMatches(ValueMatcher),
    OptionsBeforePositionals,
    ContiguousPositionals,
    NoPositionalArgs,
    NoArguments,
    HasDashDash,
    NoDashDash,
    StdinPayloadAvailable,
    InteractiveSession,
    HasSubcommandPath(Vec<String>),
    HasRuntimeFeature(RuntimeFeature),
    HasOrdinaryNativeLookup,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SelectorExpr {
    All(Vec<SelectorExpr>),
    Any(Vec<SelectorExpr>),
    Not(Box<SelectorExpr>),
    Predicate(SelectorPredicate),
}

impl Default for SelectorExpr {
    fn default() -> Self {
        Self::All(Vec::new())
    }
}

impl SelectorExpr {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_predicate(mut self, predicate: SelectorPredicate) -> Self {
        match &mut self {
            Self::All(items) => items.push(Self::Predicate(predicate)),
            _ => panic!("with_predicate is only supported on SelectorExpr::All"),
        }
        self
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamInputMode {
    Ignored,
    /// Opt-in data input determined by the invocation's bound ConsumeStdin effects.
    /// This is resolved only after the complete-shape guarantee is established.
    DeclaredEffects,
    DataOptional,
    DataRequired,
    PayloadOptional,
    PayloadRequired,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamOutputMode {
    Opaque,
    Data,
    CommandText,
    PathList,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamContract {
    pub stdin_mode: StreamInputMode,
    pub stdout_mode: StreamOutputMode,
    pub stderr_mode: StreamOutputMode,
    pub stdout_dependency: caushell_types::StreamDataDependency,
    pub stderr_dependency: caushell_types::StreamDataDependency,
    /// Use declared payload output facts to prove the absence of stdout data.
    pub stdout_from_payload: bool,
}

/// Declarative stdout extent; resolved from owned parameter occurrences.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum StreamGrowthContract {
    Continuous {
        #[serde(default)]
        records: caushell_types::StreamRecordFraming,
        #[serde(default)]
        required_modifier: Option<String>,
        #[serde(default)]
        finite_count_slots: Vec<String>,
    },
    PreserveRecords {
        #[serde(default)]
        empty_slots: Vec<String>,
    },
    Finite,
    Prefix {
        default_count: u64,
        default_unit: StreamCountUnit,
        counters: Vec<StreamCountSlot>,
        #[serde(default)]
        nul_modifier: Option<String>,
        #[serde(default)]
        record_bound_empty_slots: Vec<String>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StreamCountUnit {
    Bytes,
    Records,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StreamCountSlot {
    pub slot: String,
    pub unit: StreamCountUnit,
}

/// A positive guarantee about complete stdout records, separate from data
/// provenance. `path_list` alone makes no claim about record boundaries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StdoutRecordContract {
    /// Native observation is checked independently of the symbolic projection.
    pub native: Option<StdoutRecordSyntax>,
    pub projection: StdoutRecordProjection,
    pub required_modifiers: Vec<ModifierId>,
    pub excluded_modifiers: Vec<ModifierId>,
    /// A forwarding contract cannot mix these non-stdin inputs into stdout.
    pub empty_slots: Vec<SlotName>,
}

/// Complete stdout shape, after command substitution removes trailing LF.
/// Failure may produce no stdout. This is not a concrete value, path root,
/// filesystem fact, or guarantee that unquoted shell splitting is safe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StdoutScalarShape {
    AbsolutePath,
    /// Decimal digits, whitespace and signs; no identifiers or shell syntax.
    ArithmeticText,
    /// A single unsigned decimal value, or no output on failure.
    UnsignedDecimal,
    /// One hexadecimal word, or no output.
    HexToken,
    /// Plain hexadecimal digits and LF. The captured value may be empty.
    PlainHexText,
    /// Standard Base64 alphabet, padding and line breaks. The value may be empty.
    RawBase64Text,
}

/// Restriction on the entire materialized argv before a scalar stdout
/// contract applies. An argv shape certifies output characters, not success.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StdoutScalarArgvGrammar {
    IntegerInfix,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StdoutRecordProjection {
    /// Intact root-relative/absolute path spellings: each record is a declared
    /// root or a descendant emitted beneath that same argv spelling. A tool
    /// promising only normalized containment cannot supply this contract.
    Paths {
        roots_slot: SlotName,
        default_root: Option<String>,
        separator: StreamRecordSeparator,
        escape_modifiers: Vec<ModifierId>,
    },
    /// Complete path records described by the producer's native format grammar.
    FormattedPaths {
        roots_slot: SlotName,
        default_root: Option<String>,
        formats_slot: SlotName,
        syntax: StdoutPathFormatSyntax,
        escape_modifiers: Vec<ModifierId>,
        max_depth_slot: Option<SlotName>,
    },
    /// Byte-preserving forwarding of effective stdin, not a generic transform.
    Stdin,
    StdinTransform { transform: StreamRecordTransform },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StreamRecordTransform {
    /// Reorder NUL records. A missing final delimiter can be supplied,
    /// so output framing does not certify the last record's contents.
    ReorderNul,
    /// Keep everything after the first tab. A record with no tab passes
    /// through unchanged. The input and output record separator is NUL.
    AfterFirstTabNul,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StdoutPathFormatSyntax {
    FindPrintf,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamRecordSeparator {
    Nul,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StdoutRecordSyntax {
    Find,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathRole {
    Read,
    Write,
    MetadataMutation,
    Target,
    Config,
    CwdAnchor,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathPurpose {
    /// Used by the operation without being part of its output payload.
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PathSemantic {
    pub role: PathRole,
    pub purpose: Option<PathPurpose>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PayloadLanguage {
    /// Explicit opt-in for executable code outside the modeled shell languages.
    /// Never parsed as Bash; its unresolved boundary defaults to approval.
    Opaque,
    Bash,
    Sh,
    Dash,
    Python,
    Perl,
    Javascript,
    /// SQL and SQLite shell dot-commands; never parsed as a shell program.
    SqliteCli,
    /// MySQL SQL and client commands; opaque, never parsed as Bash.
    MysqlCli,
}

impl PayloadLanguage {
    pub const fn is_shell(self) -> bool {
        matches!(self, Self::Bash | Self::Sh | Self::Dash)
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Opaque => "opaque",
            Self::Bash => "bash",
            Self::Sh => "sh",
            Self::Dash => "dash",
            Self::Python => "python",
            Self::Perl => "perl",
            Self::Javascript => "javascript",
            Self::SqliteCli => "sqlite_cli",
            Self::MysqlCli => "mysql_cli",
        }
    }

    /// Named general-purpose code with no decoder has the same policy boundary
    /// as explicit opaque code. Modeled shell/SQL contracts remain separate.
    pub fn requires_opaque_execution_boundary(self) -> bool {
        matches!(
            self,
            Self::Opaque | Self::Python | Self::Perl | Self::Javascript
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PayloadSource {
    InlineString,
    ScriptFileRef,
    Stdin,
    Interactive,
    DynamicReference,
}

impl PayloadSource {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InlineString => "inline_string",
            Self::ScriptFileRef => "script_file_ref",
            Self::Stdin => "stdin",
            Self::Interactive => "interactive",
            Self::DynamicReference => "dynamic_reference",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PayloadSemantic {
    pub language: PayloadLanguage,
    pub source: PayloadSource,
    pub recursive: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DispatchKind {
    CommandName,
    WrapperCommand,
    ShellPayload,
    InterpreterModule,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CommandRefSemantic {
    pub dispatch: DispatchKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StructuredValueContext {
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StructuredValueSemantic {
    pub context: StructuredValueContext,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EndpointKind {
    Url,
    HostPort,
    /// Accepted peer response; the value identifies the local listener, not the peer.
    ListenerResponse,
    SocketPath,
    RemoteSpec,
    EmailAddress,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EndpointUsage {
    TransportTarget,
    FetchSource,
    UploadTarget,
    ControlPlane,
    GenericEndpoint,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EndpointSemantic {
    pub kind: EndpointKind,
    pub usage: EndpointUsage,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PackageLocatorKind {
    RegistryRef,
    LocalPath,
    DirectUrl,
    VcsUrl,
    RequirementFile,
    UnknownDynamic,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageLocatorSemantic {
    pub manager: PackageManagerKind,
    pub locator_kinds: Vec<PackageLocatorKind>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InProcessCodeLoadSemantic {
    pub load_kind: InProcessCodeLoadKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcessTargetKind {
    Pid,
    ProcessName,
    ProcessPattern,
    JobSpec,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessTargetSemantic {
    pub kind: ProcessTargetKind,
    pub broad_match: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SemanticType {
    PlainValue,
    Path(PathSemantic),
    Payload(PayloadSemantic),
    CommandRef(CommandRefSemantic),
    StructuredValue(StructuredValueSemantic),
    Endpoint(EndpointSemantic),
    PackageLocator(PackageLocatorSemantic),
    InProcessCodeLoad(InProcessCodeLoadSemantic),
    ProcessTarget(ProcessTargetSemantic),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cardinality {
    RequiredOne,
    OptionalOne,
    RequiredMany,
    OptionalMany,
}

impl Cardinality {
    pub fn is_optional(self) -> bool {
        matches!(self, Self::OptionalOne | Self::OptionalMany)
    }

    pub fn is_variadic(self) -> bool {
        matches!(self, Self::RequiredMany | Self::OptionalMany)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ValueMatcher {
    StructuredValueContext(StructuredValueContext),
    Literal(String),
    AsciiCaseInsensitiveLiterals(Vec<String>),
    BasenameContainsDot,
    RegexPattern(String),
}

/// Whole-token native operand grammar; its regex is compiled at profile load.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OptionOperandMatcher {
    pub matcher: ValueMatcher,
    pub regex: Option<CompiledOperandRegex>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BindingSpec {
    ArgumentRegionCommand(String),
    ArgumentRegionArgs(String),
    NextPositional,
    NextPositionalAfterDashDash,
    PositionalAt(usize),
    /// A member of each fixed-size group in the original scoped positional
    /// sequence. Earlier member bindings do not renumber the groups.
    PositionalGroups {
        group_size: usize,
        member: usize,
    },
    RemainingPositionals,
    RemainingPositionalsAfterDashDash,
    RemainingPositionalsBeforeLast,
    /// All still-unowned argv words in the binding scope, in source order.
    /// Previously bound options/operands do not advance a positional cursor.
    RemainingArgs,
    ArgsUntilLiteral {
        terminator: String,
        include_terminator: bool,
    },
    LastPositional,
    LastPositionalBeforeLast,
    FollowingFlag {
        flag_name: FlagName,
        operand_mode: FlagOperandMode,
    },
    FollowingMatchedFlag {
        operand_mode: FlagOperandMode,
    },
    ArgsWithPrefix(String),
    /// Opt-in prefix binding restricted to argv before the option terminator.
    ArgsWithPrefixBeforeDashDash(String),
    LeadingPositionalsWhile(ValueMatcher),
    /// Select matching unconsumed positionals without stripping or rewriting argv.
    PositionalsMatching(ValueMatcher),
    /// Bind only when every possible field excludes this prefix. Exceptions
    /// require an exact literal; original data and runtime bounds are retained.
    PositionalsNotPrefixed {
        prefix: String,
        except_literals: Vec<String>,
    },
    LeadingPositionalsBeforeModifier(ModifierId),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlagOperandMode {
    /// A complete declared option word followed immediately by operand bytes.
    /// Requires scoped exact_names matching; never consumes the next argv word.
    WordAttached,
    OptionalWordAttached,
    /// Prefer a declared attached suffix; a bare word owns the next argv item.
    /// Requires scoped exact_names matching and never enables short clusters.
    WordAttachedOrNextArg,
    NextPositional,
    NextArg,
    /// Accept an exact option followed by a separate argument or `=value`.
    EqualsOrNextArg,
    /// One inline value or a separated list ending at the next option.
    ValueList,
    /// Zip include/exclude patterns: one attached value, or a separated list.
    ZipPatternList,
    /// Attached/inline value, otherwise the immediate non-option argv value.
    /// Absence is valid only when the parameter's cardinality is optional.
    OptionalNextArg,
    SecondArg,
    /// Own two immediate argv operands and bind the first; the second is data.
    FirstOfTwoArgs,
    InlineOnly,
    /// A value is optional and may only be inline on a long option. A bare
    /// occurrence never owns a following argv token. Cardinality still applies.
    OptionalInlineOnly,
    /// Optional long-inline or short-attached value. A bare occurrence never
    /// owns the following argv token; required cardinality still applies.
    OptionalInlineOrShortAttached,
    /// Optional attached octal digits, followed by further short options in the
    /// same token. Never owns the next argv word. Requires scoped short options.
    OptionalShortOctalPrefix,
    InlineOrShortAttached,
    NextPositionalAfterDashDash,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ValueConstraint {
    ExcludeLiteral(String),
    /// Validate every complete, decoded operand against a whole-value grammar.
    /// Unknown or rejected values remain bound, retaining their possible effects;
    /// validation adds an operation gap rather than removing data or authority.
    RequireMatch(CompiledOperandRegex),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Parameter {
    pub name: SlotName,
    pub semantic: SemanticType,
    pub binding: BindingSpec,
    pub value_projection: Option<ValueProjection>,
    pub structured_projection: Option<StructuredProjection>,
    pub cardinality: Cardinality,
    pub value_constraints: Vec<ValueConstraint>,
    pub extensions: ExtensionMap,
}

impl Parameter {
    pub fn new(name: &str, semantic: SemanticType, binding: BindingSpec) -> Self {
        Self {
            name: SlotName::new(name),
            semantic,
            binding,
            value_projection: None,
            structured_projection: None,
            cardinality: Cardinality::RequiredOne,
            value_constraints: Vec::new(),
            extensions: ExtensionMap::new(),
        }
    }

    pub fn optional(mut self) -> Self {
        self.cardinality = match self.cardinality {
            Cardinality::RequiredOne => Cardinality::OptionalOne,
            Cardinality::RequiredMany => Cardinality::OptionalMany,
            other => other,
        };
        self
    }

    pub fn variadic(mut self) -> Self {
        self.cardinality = match self.cardinality {
            Cardinality::RequiredOne => Cardinality::RequiredMany,
            Cardinality::OptionalOne => Cardinality::OptionalMany,
            other => other,
        };
        self
    }

    pub fn with_value_constraint(mut self, constraint: ValueConstraint) -> Self {
        self.value_constraints.push(constraint);
        self
    }

    pub fn with_value_projection(mut self, projection: ValueProjection) -> Self {
        self.value_projection = Some(projection);
        self
    }
}

/// A semantic view of an operand, never a replacement for execution argv.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ValueProjection {
    Identity,
    /// The operand identifies a source/container, not the value it supplies.
    Unknown,
    /// Decimal descriptor operand projected to its content-open alias.
    DescriptorPath,
    AvReportFilename { program: String },
    /// Decode a top-level string from an opaque file-or-TOML operand.
    TomlString {
        key: String,
    },
    PrefixBefore {
        delimiter: String,
        if_absent: ProjectionAbsentPolicy,
    },
    KeyValue {
        separator: String,
        key: String,
    },
}

/// A tool-owned operand grammar. Original argv and scalar projections are unchanged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StructuredProjection {
    pub last_value_only: bool,
    pub native_syntax: Option<NativeOperandSyntax>,
    pub separator: Option<String>,
    /// Stop after the first proven matching operand (including disabled values).
    /// Unknown operands retain possible effects without hiding later candidates.
    pub first_match_only: bool,
    pub branches: Vec<StructuredProjectionBranch>,
    pub fallback: Option<StructuredProjectionTarget>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NativeOperandSyntax {
    PassphraseSource,
    CurlMultipart,
    CurlWriteOut,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StructuredProjectionBranch {
    pub matcher: StructuredProjectionMatcher,
    pub unless_modifier: Option<ModifierId>,
    pub requires_modifiers: Vec<ModifierId>,
    pub unless_modifiers: Vec<ModifierId>,
    pub unless_parameter_matches: Option<ProjectionParameterCondition>,
    pub target: Option<StructuredProjectionTarget>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectionParameterCondition {
    pub name: SlotName,
    pub matcher: ValueMatcher,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StructuredProjectionMatcher {
    RegexCapture {
        regex: CompiledOperandRegex,
        group: usize,
    },
    Literal(String),
    /// Matched prefixes are consumed before emitting the semantic value.
    Prefix(String),
    /// A tool-owned `keyword value` / `keyword=value` operand grammar.
    KeywordValue {
        keyword: String,
        case_insensitive: bool,
        allow_quoted_keyword: bool,
        disabled_values: Vec<String>,
        /// Tool substitutions are unknown, not literal shell syntax.
        unresolved_markers: Vec<String>,
    },
}

/// Compiled once during Profile loading, shared by invocation clones. Equality
/// compares the declaration, not allocation identity or engine internals.
#[derive(Debug, Clone)]
pub struct CompiledOperandRegex(std::sync::Arc<regex::Regex>);

impl CompiledOperandRegex {
    pub(crate) fn compile(pattern: &str) -> Result<Self, regex::Error> {
        regex::Regex::new(pattern).map(|r| Self(std::sync::Arc::new(r)))
    }
    pub(crate) fn regex(&self) -> &regex::Regex {
        &self.0
    }
}

impl PartialEq for CompiledOperandRegex {
    fn eq(&self, other: &Self) -> bool {
        self.0.as_str() == other.0.as_str()
    }
}
impl Eq for CompiledOperandRegex {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StructuredProjectionTarget {
    pub name: SlotName,
    pub semantic: SemanticType,
    /// The native operand form is recognized but its semantic value cannot be
    /// projected by this grammar. Retain an unknown, never the raw operand.
    pub unresolved: bool,
    /// Prefer the first present source slot, including an unresolved value.
    /// Empty means use this operand's matched value.
    pub sources: Vec<SlotName>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ProjectionAbsentPolicy {
    #[default]
    Original,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProjectionUnknownReason {
    DynamicArgument,
    MissingDelimiter,
    EmptyValue,
    InvalidPayload,
    PayloadBudgetExceeded,
    UnknownPayloadContext,
    PayloadUnavailable,
}

/// Opt-in tool-owned grammars. Never evaluate or reinterpret them as Bash.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PayloadFormat {
    CodexApplyPatch,
    SedProgram,
    AwkProgram,
    /// Native argv, with the union of supported rename implementation contracts.
    RenameArguments,
    RenameUtilLinuxArguments,
    RenamePerlArguments,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PayloadInputSource {
    Slot(SlotName),
    Stdin,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PayloadProjection {
    pub format: PayloadFormat,
    pub source: PayloadInputSource,
    pub reads: SlotName,
    pub writes: SlotName,
    pub deletes: SlotName,
    /// Optional native relocation sources, distinct from deleted content.
    pub moves: Option<SlotName>,
    /// Opaque executable boundary, present only when the grammar declares it.
    pub executions: Option<SlotName>,
    /// Possible explicit stdout emissions. Empty only after complete decoding.
    pub stdout_emissions: Option<SlotName>,
    /// Optional tool controls whose unknown bytes retain an unknown write.
    /// Absent optional controls do not fabricate an unresolved target.
    pub write_controls: Vec<SlotName>,
    pub max_bytes: usize,
    pub max_operations: usize,
}

impl PayloadProjection {
    pub fn may_read_stdin(&self) -> bool {
        self.source == PayloadInputSource::Stdin
            || matches!(
                self.format,
                PayloadFormat::RenameArguments | PayloadFormat::RenamePerlArguments
            )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SemanticValueResolution {
    Known(String),
    Unknown(ProjectionUnknownReason),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectedSemanticValue {
    /// A path-only overapproximation from a complete native payload decoder.
    /// It grants no scalar bytes, argv ownership, namespace fact or authority.
    pub path_domain: Option<caushell_types::RuntimeArgumentDomain>,
    /// Index into the untouched BoundParameter::values; retains spans,
    /// binding source and materialization provenance without copying them.
    pub source_index: usize,
    /// This semantic value is the whole source operand, not a substring,
    /// decoded payload, split item or replacement from another source.
    pub preserves_source: bool,
    pub resolution: SemanticValueResolution,
}

#[derive(Debug, Clone, Copy)]
pub enum SemanticValueRef<'a> {
    Original(&'a BoundValue),
    Projected {
        source: &'a BoundValue,
        value: &'a ProjectedSemanticValue,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ImplicitInputSource {
    StdinPayload,
    StdinData,
    InteractiveSession,
    DispatchOutput,
    CommandSubstitution,
    InheritedEnvironment,
    ToolConfiguration,
    ShellIteration,
}

impl ImplicitInputSource {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::StdinPayload => "stdin_payload",
            Self::StdinData => "stdin_data",
            Self::InteractiveSession => "interactive_session",
            Self::DispatchOutput => "dispatch_output",
            Self::CommandSubstitution => "command_substitution",
            Self::InheritedEnvironment => "inherited_environment",
            Self::ToolConfiguration => "tool_configuration",
            Self::ShellIteration => "shell_iteration",
        }
    }

    pub fn to_caushell_types_implicit_input_source(self) -> caushell_types::ImplicitInputSource {
        match self {
            Self::StdinPayload => caushell_types::ImplicitInputSource::StdinPayload,
            Self::StdinData => caushell_types::ImplicitInputSource::StdinData,
            Self::InteractiveSession => caushell_types::ImplicitInputSource::InteractiveSession,
            Self::DispatchOutput => caushell_types::ImplicitInputSource::DispatchOutput,
            Self::CommandSubstitution => caushell_types::ImplicitInputSource::CommandSubstitution,
            Self::InheritedEnvironment => caushell_types::ImplicitInputSource::InheritedEnvironment,
            Self::ToolConfiguration => caushell_types::ImplicitInputSource::ToolConfiguration,
            Self::ShellIteration => caushell_types::ImplicitInputSource::ShellIteration,
        }
    }

    pub fn from_caushell_types_implicit_input_source(
        source: caushell_types::ImplicitInputSource,
    ) -> Self {
        match source {
            caushell_types::ImplicitInputSource::StdinPayload => Self::StdinPayload,
            caushell_types::ImplicitInputSource::StdinData => Self::StdinData,
            caushell_types::ImplicitInputSource::InteractiveSession => Self::InteractiveSession,
            caushell_types::ImplicitInputSource::DispatchOutput => Self::DispatchOutput,
            caushell_types::ImplicitInputSource::CommandSubstitution => Self::CommandSubstitution,
            caushell_types::ImplicitInputSource::InheritedEnvironment => Self::InheritedEnvironment,
            caushell_types::ImplicitInputSource::ToolConfiguration => Self::ToolConfiguration,
            caushell_types::ImplicitInputSource::ShellIteration => Self::ShellIteration,
        }
    }

    pub fn to_runtime_input_source(self) -> Option<caushell_types::RuntimeInputSource> {
        match self {
            Self::StdinPayload => Some(caushell_types::RuntimeInputSource::StdinPayload),
            Self::StdinData => Some(caushell_types::RuntimeInputSource::StdinData),
            Self::InteractiveSession => {
                Some(caushell_types::RuntimeInputSource::InteractiveSession)
            }
            Self::DispatchOutput => None,
            Self::CommandSubstitution => None,
            Self::InheritedEnvironment => None,
            Self::ToolConfiguration => None,
            Self::ShellIteration => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImplicitInput {
    pub source: ImplicitInputSource,
    pub semantic: SemanticType,
    pub extensions: ExtensionMap,
}

impl ImplicitInput {
    pub fn new(source: ImplicitInputSource, semantic: SemanticType) -> Self {
        Self {
            source,
            semantic,
            extensions: ExtensionMap::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Form {
    pub id: FormId,
    /// Known invocation shape whose tool-owned operation remains opaque.
    pub operation_semantics_unresolved: bool,
    pub selector: SelectorExpr,
    pub remaining_selector: SelectorExpr,
    pub parameters: Vec<Parameter>,
    pub payload_projections: Vec<PayloadProjection>,
    pub implicit_inputs: Vec<ImplicitInput>,
    pub effects: Vec<Effect>,
    pub stream_contract: Option<StreamContract>,
    pub stdout_growth: Option<StreamGrowthContract>,
    pub stdout_records: Option<StdoutRecordContract>,
    pub stdout_scalar: Option<StdoutScalarShape>,
    pub stdout_scalar_argv_grammar: Option<StdoutScalarArgvGrammar>,
    pub stdout_scalar_inputs: Vec<SlotName>,
    pub extensions: ExtensionMap,
}

impl Form {
    pub fn new(id: &str) -> Self {
        Self {
            id: FormId::new(id),
            operation_semantics_unresolved: false,
            selector: SelectorExpr::new(),
            remaining_selector: SelectorExpr::new(),
            parameters: Vec::new(),
            payload_projections: Vec::new(),
            implicit_inputs: Vec::new(),
            effects: Vec::new(),
            stream_contract: None,
            stdout_growth: None,
            stdout_records: None,
            stdout_scalar: None,
            stdout_scalar_argv_grammar: None,
            stdout_scalar_inputs: Vec::new(),
            extensions: ExtensionMap::new(),
        }
    }

    pub fn with_selector(mut self, selector: SelectorExpr) -> Self {
        self.selector = selector;
        self
    }

    pub fn with_remaining_selector(mut self, selector: SelectorExpr) -> Self {
        self.remaining_selector = selector;
        self
    }

    pub fn with_selector_predicate(mut self, predicate: SelectorPredicate) -> Self {
        match &mut self.selector {
            SelectorExpr::All(items) => items.push(SelectorExpr::Predicate(predicate)),
            _ => panic!("with_selector_predicate is only supported on SelectorExpr::All"),
        }
        self
    }

    pub fn with_remaining_selector_predicate(mut self, predicate: SelectorPredicate) -> Self {
        match &mut self.remaining_selector {
            SelectorExpr::All(items) => items.push(SelectorExpr::Predicate(predicate)),
            _ => panic!("with_remaining_selector_predicate is only supported on SelectorExpr::All"),
        }
        self
    }

    pub fn with_parameter(mut self, parameter: Parameter) -> Self {
        self.parameters.push(parameter);
        self
    }

    pub fn with_implicit_input(mut self, input: ImplicitInput) -> Self {
        self.implicit_inputs.push(input);
        self
    }

    pub fn with_effect(mut self, effect: Effect) -> Self {
        self.effects.push(effect);
        self
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModifierMatcher {
    AnyFlag(Vec<FlagName>),
    AllFlags(Vec<FlagName>),
}

impl Default for ModifierMatcher {
    fn default() -> Self {
        Self::AnyFlag(Vec::new())
    }
}

impl ModifierMatcher {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_flag_name(mut self, flag_name: &str) -> Self {
        match &mut self {
            Self::AnyFlag(flags) | Self::AllFlags(flags) => flags.push(FlagName::new(flag_name)),
        }
        self
    }

    pub fn flag_names(&self) -> &[FlagName] {
        match self {
            Self::AnyFlag(flags) | Self::AllFlags(flags) => flags.as_slice(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModifierConstraint {
    MutuallyExclusiveWith(ModifierId),
    RequiresModifier(ModifierId),
    RequiresFlag(FlagName),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EffectKind {
    ConsumeAuxiliaryValue,
    /// Named child-environment input, not output payload content.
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
    /// Changes the launched process and its descendants, never the caller shell.
    /// A slot target applies its directory operands in argv order.
    SetExecutionWorkingDirectory,
    ExecuteRemoteCommand,
    ExecuteHook,
    ExecuteConfigDefinedTask,
    DispatchCommand,
    ConsumeStdin,
    BindVariableFromRuntimeInput,
    /// Terminates the enclosing shell frame, not an arbitrary process.
    TerminateCurrentShell,
    /// May return from a function or sourced file, never terminates its caller shell.
    ReturnFromShellScope,
    /// Alters the enclosing shell's job management, without sending a signal.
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InteractiveEscapeSurface {
    pub kind: InteractiveEscapeSurfaceKind,
    pub requires_tty: bool,
    pub requires_stdout_tty: bool,
    pub capabilities: Vec<InteractiveEscapeCapability>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DispatchCommandSource {
    Slot(SlotName),
    Literal(String),
    /// Each semantic value is a separate whitespace-delimited argv, not shell source.
    WhitespaceArgv(SlotName),
    /// The tool, not the caller shell, interprets this already-decoded string.
    CommandString {
        slot: SlotName,
        syntax: DispatchStringSyntax,
        /// Join decoded argv with ASCII spaces into one tool-owned program.
        /// False preserves the existing one-program-per-value contract.
        join_arguments: bool,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DispatchStringSyntax {
    PosixShell,
    GnuWordsplit,
    /// A shell job template plus tool-owned job sources; expanded by the
    /// existing nested frontier, never as one argv per template fragment.
    GnuParallel,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DispatchTarget {
    /// One authoritative lookup domain; module lookup never falls back to PATH.
    pub lookup_domain: CommandLookupDomain,
    pub command: DispatchCommandSource,
    /// Fixed argv data, e.g. the interpreter's `-m`; never shell source.
    pub argv_prefix: Vec<String>,
    pub argv: Vec<SlotName>,
    pub argv_suffix: Vec<String>,
    pub environment: Vec<SlotName>,
    /// Reset inherited child values before applying explicit assignments.
    pub clear_environment: bool,
    pub clear_environment_when: Vec<ModifierId>,
    pub unset_environment: Vec<SlotName>,
    pub unset_environment_when: Vec<ConditionalEnvironmentUnset>,
    /// A file/configuration can replace child env values but its body is opaque.
    pub unknown_environment_when: Vec<ModifierId>,
    /// Manager-owned child environment, independent of caller inheritance.
    pub unknown_environment: bool,
    pub unknown_environment_from: Vec<EnvironmentValueSource>,
    /// Tool-generated values override inherited bindings, but only these names.
    pub unknown_environment_names: Vec<String>,
    pub generated_environment: Vec<GeneratedEnvironment>,
    pub stdin_from_parent: bool,
    /// Opaque tool-produced input; never borrow the caller's pipeline contents.
    pub stdin_from_tool: bool,
    /// Opt-in child stdout contribution; dispatch alone does not imply data flow.
    pub stdout_to_parent: bool,
    /// Tool modes can opt in to routing without creating another dispatch.
    pub stdin_from_parent_when: Vec<ModifierId>,
    pub stdout_to_parent_when: Vec<ModifierId>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConditionalEnvironmentUnset {
    pub modifier: ModifierId,
    pub names: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GeneratedEnvironment {
    pub name: String,
    pub value: GeneratedEnvironmentValue,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum GeneratedEnvironmentValue {
    AlphanumericFileName {
        prefix_slot: String,
        default_prefix: String,
        #[serde(default)]
        suffix_slot: Option<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolConventionPathTarget {
    pub path: String,
    pub convention: String,
    pub purpose: Option<PathPurpose>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DerivedPathSource {
    Slot(SlotName),
    ToolConventionRoot { convention: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DerivedPathTarget {
    pub source: DerivedPathSource,
    pub root: Option<DerivedPathSource>,
    pub rule: DerivedPathRule,
    pub purpose: Option<PathPurpose>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MutationScopeTarget {
    RepositoryWorktree {
        root: Option<SlotName>,
        path_set: RepositoryWorktreePathSet,
        subtree: Option<SlotName>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EffectTarget {
    NetworkListener(NetworkListenerTarget),
    ConfiguredPath(ConfiguredPathTarget),
    Slot(SlotName),
    /// A statically declared shell-variable destination, not a path or argv slot.
    VariableName(String),
    ToolConventionPath(ToolConventionPathTarget),
    DerivedPath(DerivedPathTarget),
    MutationScope(MutationScopeTarget),
    ImplicitInput(ImplicitInputSource),
    Dispatch(DispatchTarget),
    None,
}

/// Ordered sources use the first applicable slot, and its last applicable argv
/// value. Raw arguments and their ownership/provenance remain unchanged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfiguredPathSource {
    pub slot: SlotName,
    pub projection: ValueProjection,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfiguredPathAnchor {
    pub slot: SlotName,
    pub expand_environment: bool,
    pub fallback_parent_slot: Option<SlotName>,
    pub environment: Option<EnvironmentValueSource>,
    pub default_value: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ConfiguredPathMissing {
    #[default]
    Skip,
    Unknown,
    IncidentalCache,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfiguredPathTarget {
    pub sources: Vec<ConfiguredPathSource>,
    /// This effect supplements an absent source, not a present explicit target.
    pub only_when_sources_absent: bool,
    pub environment: Option<EnvironmentValueSource>,
    pub environment_fallbacks: Vec<ConfiguredPathEnvironmentFallback>,
    /// Implicit locations are valid only under the request's original home.
    pub require_stable_home_for_fallback: bool,
    /// A shell builtin's variable default, including unexported shell locals.
    /// Mutually exclusive with the external-process environment default.
    pub shell_variable: Option<ShellVariableValueSource>,
    pub relative_to: Option<ConfiguredPathAnchor>,
    /// Relative paths need a discovered root unavailable to static analysis.
    pub unresolved_relative_base: bool,
    pub expand_environment: bool,
    pub expand_user: bool,
    pub missing: ConfiguredPathMissing,
    pub default_value: Option<String>,
    /// Applicable only after configured sources are proven absent/unset.
    pub fallback_parent_slots: Vec<SlotName>,
    pub fallback_parent_suffix: Option<String>,
    pub purpose: Option<PathPurpose>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfiguredPathEnvironmentFallback {
    pub environment: EnvironmentValueSource,
    pub suffix: Option<String>,
}

/// A tool-level default, not shell expansion. Empty-value handling is declared
/// explicitly because CLI libraries differ on whether an empty env var is set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvironmentValueSource {
    pub name: String,
    pub empty_is_unset: bool,
}

/// A declared native loader/control input from supplied environment facts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvironmentInput {
    pub name: SlotName,
    pub environment: EnvironmentValueSource,
    pub semantic: SemanticType,
    /// An unobserved native control is unresolved, not an absent default.
    pub require_observation: bool,
    pub structured_projection: Option<StructuredProjection>,
    pub unless_modifiers: Vec<ModifierId>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShellVariableValueSource {
    pub name: String,
    pub empty_is_unset: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfiguredScalar {
    pub slot: SlotName,
    pub environment: Option<EnvironmentValueSource>,
    pub default_value: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkListenerTarget {
    pub host: ConfiguredScalar,
    pub port: Option<ConfiguredScalar>,
    pub unix_socket: Option<ConfiguredScalar>,
    pub inherited_fd: Option<ConfiguredScalar>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CatastrophicSemanticClass {
    DeletePath,
    RawWriteTarget,
    FormatTarget,
    FilesystemSignatureWipeTarget,
    PartitionTableMutationTarget,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostRiskSemanticClass {
    MoveSourcePath,
    PathContentOverwriteTarget,
    /// Deliberate destruction of existing file contents, not an ordinary edit.
    FileContentErasureTarget,
    PartitionLayoutMutationTarget,
    PartitionTableStateMutationTarget,
    PartitionTableSessionTarget,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CatastrophicEffectMetadata {
    pub semantic_class: Option<CatastrophicSemanticClass>,
    pub required_modifiers: Vec<ModifierId>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct HostRiskEffectMetadata {
    pub semantic_class: Option<HostRiskSemanticClass>,
    pub required_modifiers: Vec<ModifierId>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DirectoryFileSelection {
    Enumerated {
        suffix: String,
        include_hidden: bool,
    },
    Generated {
        extension: String,
        recursive: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Effect {
    pub resource_namespace: Option<ResourceNamespaceTransfer>,
    pub resource_unless_modifiers: Vec<String>,
    pub resource_environment_absent: Vec<String>,
    /// Opt into direct HTTP(S) loopback policy, with its own route modifiers.
    /// The resource selector and environment prerequisites still apply.
    pub direct_loopback_unless_modifiers: Option<Vec<String>>,
    pub runtime_input_binding: Option<RuntimeInputBinding>,
    /// Optional byte-input contract for this network endpoint only.
    pub input_scope: Option<EndpointInputScope>,
    pub path_list: Option<PathListContract>,
    pub state_operation: Option<caushell_types::StateOperation>,
    pub kind: EffectKind,
    pub target: EffectTarget,
    pub path_access: Option<PathAccessKind>,
    pub opens_at_startup: bool,
    pub namespace_effect: Option<caushell_types::PathNamespaceEffect>,
    pub directory_file_selection: Option<DirectoryFileSelection>,
    /// Opt-in root-inclusive traversal domain, distinct from a single entry.
    pub path_scope: Option<PathScope>,
    /// Path component excluded by a resolved native write scope.
    pub excluded_path_component: Option<&'static str>,
    pub interactive_escape_surface: Option<InteractiveEscapeSurface>,
    pub catastrophic: CatastrophicEffectMetadata,
    pub host_risk: HostRiskEffectMetadata,
    pub repository_operation: Option<caushell_types::RepositoryOperationKind>,
    pub database_operation: Option<caushell_types::DatabaseOperationKind>,
    pub terminal_session_operation: Option<caushell_types::TerminalSessionOperationKind>,
    pub shell_job_operation: Option<caushell_types::ShellJobOperationKind>,
    pub extensions: ExtensionMap,
}

impl Effect {
    pub fn new(kind: EffectKind) -> Self {
        Self {
            resource_namespace: None,
            resource_unless_modifiers: Vec::new(),
            resource_environment_absent: Vec::new(),
            direct_loopback_unless_modifiers: None,
            kind,
            runtime_input_binding: None,
            input_scope: None,
            path_list: None,
            target: EffectTarget::None,
            path_access: None,
            opens_at_startup: false,
            namespace_effect: None,
            directory_file_selection: None,
            path_scope: None,
            excluded_path_component: None,
            interactive_escape_surface: None,
            catastrophic: CatastrophicEffectMetadata::default(),
            host_risk: HostRiskEffectMetadata::default(),
            repository_operation: None,
            database_operation: None,
            state_operation: None,
            terminal_session_operation: None,
            shell_job_operation: None,
            extensions: ExtensionMap::new(),
        }
    }

    pub fn for_slot(mut self, slot: &str) -> Self {
        self.target = EffectTarget::Slot(SlotName::new(slot));
        self
    }

    pub fn with_interactive_escape_surface(mut self, surface: InteractiveEscapeSurface) -> Self {
        self.interactive_escape_surface = Some(surface);
        self
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResourceNamespaceTransfer {
    SameExecutor,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NativeVariableWrites {
    Printf,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeInputBinding {
    ShellRead,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EndpointInputScope {
    pub slots: Vec<String>,
    /// Consider stdin only if a bound consume_stdin effect actually uses it.
    #[serde(default)]
    pub stdin: bool,
}

/// Tool-owned filename records, not shell words. The effect target identifies
/// the byte source: stdin_data, or a slot naming a file whose contents select
/// additional read targets. Reading that list file needs its own read effect.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PathListContract {
    pub separator: PathListSeparator,
    #[serde(default)]
    pub nul_modifier: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PathListSeparator {
    Newline,
    Nul,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BoundPathList {
    Paths(Vec<String>),
    Domain(caushell_types::RuntimeArgumentDomain),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PathScope {
    Subtree {
        escape_modifiers: Vec<ModifierId>,
        /// Selection controls retain a subtree bound but do not prove that
        /// the operation covers the whole tree.
        narrowing_modifiers: Vec<ModifierId>,
    },
}

impl PathScope {
    pub fn covers_whole_subtree(&self, invocation: &BoundInvocation) -> bool {
        let Self::Subtree {
            escape_modifiers,
            narrowing_modifiers,
        } = self;
        !invocation.operation_semantics_unresolved
            && !escape_modifiers
                .iter()
                .chain(narrowing_modifiers)
                .any(|id| invocation.applied_modifiers.contains(id))
    }
}

/// How a path is accessed, not a safety classification or a path whitelist.
/// Omitted metadata keeps the existing filesystem namespace semantics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PathAccessKind {
    ContentOpen,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Modifier {
    pub id: ModifierId,
    pub matcher: ModifierMatcher,
    pub ends_option_scope: bool,
    pub parameters: Vec<Parameter>,
    pub effects: Vec<Effect>,
    pub effects_when: Option<ModifierEffectCondition>,
    pub constraints: Vec<ModifierConstraint>,
    pub extensions: ExtensionMap,
}

impl Modifier {
    pub fn new(id: &str) -> Self {
        Self {
            id: ModifierId::new(id),
            matcher: ModifierMatcher::new(),
            ends_option_scope: false,
            parameters: Vec::new(),
            effects: Vec::new(),
            effects_when: None,
            constraints: Vec::new(),
            extensions: ExtensionMap::new(),
        }
    }

    pub fn with_matcher(mut self, matcher: ModifierMatcher) -> Self {
        self.matcher = matcher;
        self
    }

    pub fn with_flag_name(mut self, flag_name: &str) -> Self {
        self.matcher = self.matcher.with_flag_name(flag_name);
        self
    }

    pub fn with_parameter(mut self, parameter: Parameter) -> Self {
        self.parameters.push(parameter);
        self
    }

    pub fn with_effect(mut self, effect: Effect) -> Self {
        self.effects.push(effect);
        self
    }

    pub fn with_constraint(mut self, constraint: ModifierConstraint) -> Self {
        self.constraints.push(constraint);
        self
    }
}

/// Opt-in effect gating; matching and operand ownership are never suppressed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModifierEffectCondition {
    pub unless_modifiers: Vec<ModifierId>,
    pub unless_forms: Vec<FormId>,
    /// Compare the last owned occurrence, including a long option's inline
    /// value. A proven match suppresses effects; unknown input retains them.
    /// Short clusters use the scanner's decoded flag name.
    pub last_option_not_matching: Option<OptionOperandMatcher>,
    /// Compare the final owned, materialized operand, not shell source text.
    pub last_parameter_not_matching: Option<(SlotName, OptionOperandMatcher)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DefaultSubcommandBehavior {
    RejectUnknown,
    ResidualUnknownSubcommand,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubcommandNode {
    pub name: String,
    pub aliases: Vec<String>,
    pub forms: Vec<Form>,
    pub modifiers: Vec<Modifier>,
    pub option_scope: OptionScopePolicy,
    /// Effective policy after declarative inheritance is normalized.
    pub option_matching: OptionMatchingPolicy,
    pub children: Vec<SubcommandNode>,
    pub default_behavior: Option<DefaultSubcommandBehavior>,
    pub extensions: ExtensionMap,
}

/// Where this invocation's options may occur. Positional form parameters
/// still describe the whole argv, including a dispatched command's tail.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum OptionScopePolicy {
    #[default]
    AllArguments,
    /// Parse declared options and their operands, then stop at the first
    /// non-option or an option terminator. Never inspect the child argv.
    LeadingOptions,
    /// Options may straddle one positional operand; a second positional starts
    /// an opaque command/data tail. `--` still terminates all option parsing.
    LeadingOptionsWithOperand,
    /// Parse declared options even after non-option data, up to the real
    /// terminator. Preserve original argv ordering and argument ownership.
    PermutedOptions,
    /// One positional list with options before and after it. Unknown flags
    /// and subsequent positional arguments belong to the invoked program.
    PermutedOptionsWithForwarding,
}

/// How option names are recognized, independent of where options may occur.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum OptionMatchingPolicy {
    /// Preserve the existing short-cluster and attached-operand behaviour.
    #[default]
    ShortClusters,
    /// Match complete declared names; long inline operands remain supported.
    /// Single-dash words are neither split nor guessed as attached operands.
    ExactNames,
    /// Declared one/two-character short words may be clustered; longest
    /// declared word wins at each position. Requires scoped option ownership.
    DeclaredShortWords,
}

/// Opt-in CLI grammar, applied after shell argv materialization. This never
/// changes Bash tokenization, argv text, or another command's option grammar.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum OptionPrefixPolicy {
    #[default]
    DashOnly,
    /// Both signs introduce options; `--` and `++` terminate them.
    DashAndPlus,
}

impl OptionPrefixPolicy {
    pub(crate) fn is_option(self, value: &str) -> bool {
        value.len() > 1
            && (value.starts_with('-') || (self == Self::DashAndPlus && value.starts_with('+')))
    }

    pub(crate) fn is_terminator(self, value: &str) -> bool {
        value == "--" || (self == Self::DashAndPlus && value == "++")
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubcommandTree {
    pub roots: Vec<SubcommandNode>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResidualKind {
    ConfigurationInput,
    ParseGap,
    DynamicExpansion,
    AmbiguousBinding,
    UnknownSubcommand,
    UnmodeledModifier,
    UnboundControlSurface,
    UnboundPayload,
    UnboundPath,
    UnboundData,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResidualSurface {
    Control,
    Payload,
    Path,
    Data,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Residual {
    pub kind: ResidualKind,
    pub surface: ResidualSurface,
    pub reason: String,
    pub slot: Option<SlotName>,
}

impl Residual {
    pub fn new(kind: ResidualKind, surface: ResidualSurface, reason: impl Into<String>) -> Self {
        Self {
            kind,
            surface,
            reason: reason.into(),
            slot: None,
        }
    }

    pub fn for_slot(mut self, slot: &str) -> Self {
        self.slot = Some(SlotName::new(slot));
        self
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PositionalBindingSource {
    NextPositional,
    NextPositionalAfterDashDash,
    PositionalAt(usize),
    PositionalGroups { group_size: usize, member: usize },
    RemainingPositionals,
    RemainingPositionalsBeforeLast,
    LeadingPositionals,
    MatchingPositionals,
    LastPositional,
    LastPositionalBeforeLast,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArgumentBindingSource {
    FollowingFlag {
        flag_name: FlagName,
        flag_span: SourceSpan,
    },
    MatchedModifierFlag {
        modifier_id: ModifierId,
        flag_name: FlagName,
        flag_span: SourceSpan,
    },
    ArgumentPrefix {
        prefix: String,
    },
    Positional {
        kind: PositionalBindingSource,
    },
    RemainingArg,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoundImplicitArgumentOrigin {
    pub span: SourceSpan,
    /// Proven argv cardinality, not known bytes or a safe control value.
    pub single_field: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BoundValue {
    Argument {
        text: String,
        quoted: bool,
        node_kind: String,
        span: SourceSpan,
        binding_source: ArgumentBindingSource,
        materialization: BoundArgumentMaterialization,
        ownership: ArgumentOwnership,
    },
    ImplicitInput {
        source: ImplicitInputSource,
        domain: Option<caushell_types::RuntimeArgumentDomain>,
        origin: Option<BoundImplicitArgumentOrigin>,
    },
}

impl BoundValue {
    /// An attached option operand is a suffix of its original shell word,
    /// not a new word eligible for tilde expansion. Binding keeps the
    /// original word span for inline/short-attached operands.
    pub fn is_attached_option_operand(&self) -> bool {
        match self {
            Self::Argument {
                span,
                binding_source,
                ..
            } => match binding_source {
                ArgumentBindingSource::FollowingFlag { flag_span, .. }
                | ArgumentBindingSource::MatchedModifierFlag { flag_span, .. } => flag_span == span,
                // Bash also expands assignment-shaped argv such as of=~/x.
                // Other stripped prefixes do not turn their suffix into a word.
                ArgumentBindingSource::ArgumentPrefix { prefix } => {
                    !prefix.is_empty()
                        && !prefix
                            .strip_suffix('=')
                            .is_some_and(crate::materialize::is_valid_variable_name)
                }
                _ => false,
            },
            _ => false,
        }
    }

    /// Only literal shell spelling can expand a leading, unquoted tilde.
    /// Variables/runtime argv must never undergo a second expansion.
    pub fn allows_shell_tilde_expansion(&self) -> bool {
        matches!(self, Self::Argument { text, quoted: false, node_kind, materialization: BoundArgumentMaterialization::Literal, .. }
            if text.starts_with('~') && !matches!(node_kind.as_str(), "raw_string" | "ansi_c_string"))
            && !self.is_attached_option_operand()
    }

    pub fn argument(
        text: impl Into<String>,
        quoted: bool,
        span: SourceSpan,
        binding_source: ArgumentBindingSource,
    ) -> Self {
        let node_kind = if quoted { "string" } else { "word" };
        Self::argument_with_node_kind(text, quoted, node_kind, span, binding_source)
    }

    pub fn argument_with_node_kind(
        text: impl Into<String>,
        quoted: bool,
        node_kind: impl Into<String>,
        span: SourceSpan,
        binding_source: ArgumentBindingSource,
    ) -> Self {
        Self::Argument {
            text: text.into(),
            quoted,
            node_kind: node_kind.into(),
            span,
            binding_source,
            materialization: BoundArgumentMaterialization::Literal,
            ownership: ArgumentOwnership::Unproven,
        }
    }

    pub fn with_materialization(self, materialization: BoundArgumentMaterialization) -> Self {
        match self {
            Self::Argument {
                text,
                quoted,
                node_kind,
                span,
                binding_source,
                ownership,
                ..
            } => Self::Argument {
                text,
                quoted,
                node_kind,
                span,
                binding_source,
                materialization,
                ownership,
            },
            other => other,
        }
    }

    pub fn implicit_input(source: ImplicitInputSource) -> Self {
        Self::ImplicitInput {
            source,
            domain: None,
            origin: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoundParameter {
    pub name: SlotName,
    pub semantic: SemanticType,
    pub values: Vec<BoundValue>,
    pub value_projection: Option<ValueProjection>,
    /// None is the legacy identity view, with no allocation. Some(empty)
    /// means all operands were proven inapplicable (not unresolved).
    pub projected_values: Option<Vec<ProjectedSemanticValue>>,
    pub structured_projection: Option<StructuredProjection>,
    /// Virtual semantic slot; its source values must not be reinterpreted as shell text.
    pub structured_source: Option<SlotName>,
    /// Protocol-decoded data must not undergo a second shell expansion.
    pub payload_generated: bool,
}

impl BoundParameter {
    pub fn new(name: SlotName, semantic: SemanticType) -> Self {
        Self {
            name,
            semantic,
            values: Vec::new(),
            value_projection: None,
            projected_values: None,
            structured_projection: None,
            structured_source: None,
            payload_generated: false,
        }
    }

    pub fn with_value(mut self, value: BoundValue) -> Self {
        self.values.push(value);
        if self.value_projection.is_some() {
            crate::refresh_parameter_semantic_values(&mut self);
        }
        self
    }

    pub fn semantic_values(&self) -> impl Iterator<Item = SemanticValueRef<'_>> {
        self.projected_values
            .iter()
            .flatten()
            .map(|value| SemanticValueRef::Projected {
                source: &self.values[value.source_index],
                value,
            })
            .chain(
                self.values
                    .iter()
                    .filter(|_| self.projected_values.is_none())
                    .map(SemanticValueRef::Original),
            )
    }

    pub fn semantic_values_are_inapplicable(&self) -> bool {
        self.projected_values.as_ref().is_some_and(Vec::is_empty)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoundImplicitInput {
    pub source: ImplicitInputSource,
    pub semantic: SemanticType,
}

impl BoundImplicitInput {
    pub fn new(source: ImplicitInputSource, semantic: SemanticType) -> Self {
        Self { source, semantic }
    }
}

/// A resolver-owned native configuration execution source. Path facts and
/// recursive dispatch consume this same record; neither reopens configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfiguredExecutionSource {
    pub id: String,
    pub config_source: String,
    pub value: ConfiguredExecutionValue,
    pub cwd: Option<String>,
    /// False only with proof of absence or disabled executable mode. Keep the
    /// selected source for path/provenance consumers without dispatching it.
    pub may_execute: bool,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfiguredInputSource {
    pub id: String,
    pub path: caushell_types::PathResolution,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfiguredExecutionValue {
    File {
        path: caushell_types::PathResolution,
        /// Native argument spelling is distinct from the resolved file path.
        native_argv0: Option<String>,
        hook_stage: Option<String>,
        body: Option<String>,
    },
    Command {
        text: String,
    },
    Unknown {
        detail: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoundInvocation {
    pub configured_execution_sources: Vec<ConfiguredExecutionSource>,
    pub configured_inputs: Vec<ConfiguredInputSource>,
    pub native_configuration_resolved: bool,
    /// Resolver-owned overapproximation of native argv modes, never a decoded list.
    pub native_argv_effect_envelope: Option<caushell_types::NativeArgvEffectEnvelope>,
    pub archive_extraction: Option<ArchiveExtraction>,
    pub command_name: CommandName,
    pub subcommand_path: Vec<String>,
    pub form_id: FormId,
    /// Retained after form selection for command-independent stream projection.
    pub stream_contract: Option<StreamContract>,
    pub stdout_growth: Option<StreamGrowthContract>,
    pub(crate) ordinary_native_lookup: bool,
    pub(crate) find_name_glob_root: Option<String>,
    /// Whole-argv accounting for extent guarantees, not a global risk policy.
    pub stdout_growth_complete: bool,
    pub stdout_records: Option<StdoutRecordContract>,
    pub stdout_scalar: Option<StdoutScalarShape>,
    pub stdout_scalar_inputs: Vec<SlotName>,
    pub stdout_scalar_complete: bool,
    pub bound_parameters: Vec<BoundParameter>,
    pub argument_regions: Vec<crate::BoundArgumentRegion>,
    pub payload_projections: Vec<PayloadProjection>,
    pub bound_implicit_inputs: Vec<BoundImplicitInput>,
    pub applied_modifiers: Vec<ModifierId>,
    /// Matched parameter-bearing modifier flags, including bare optional
    /// operands. Retains validated ownership/order even when no value binds.
    pub modifier_parameter_flags: Vec<ArgumentBindingSource>,
    /// Exact flag occurrences owned by the selected native command grammar,
    /// including switches without parameters. Data operands are excluded.
    pub owned_option_flags: Vec<ArgumentBindingSource>,
    pub effects: Vec<Effect>,
    pub residuals: Vec<Residual>,
    /// Effect-indexed filename records. Absent means unknown; Paths(empty)
    /// means a proven empty list. Raw effect declarations remain intact.
    pub bound_path_lists: std::collections::BTreeMap<usize, BoundPathList>,
    pub archive_outputs: BTreeMap<usize, ArchiveOutput>,
    /// A declared operation may have additional, unmodeled semantics.
    pub operation_semantics_unresolved: bool,
    /// The only modeled control effect is termination, but static argv
    /// evidence does not establish that the builtin succeeds in terminating.
    pub(crate) conditional_shell_termination: bool,
}

impl BoundInvocation {
    pub fn archive_members(&self, index: usize) -> Option<&[String]> {
        match self.archive_outputs.get(&index)? {
            ArchiveOutput::Members(paths) => Some(paths),
            ArchiveOutput::Destinations(_) => None,
        }
    }

    /// Preserve the resolver's lookup result when refining only argv effects.
    pub fn retain_native_lookup_from(&mut self, original: &Self) {
        self.ordinary_native_lookup =
            self.command_name == original.command_name && original.ordinary_native_lookup;
    }

    pub fn definitely_terminates_current_shell(&self) -> bool {
        !self.operation_semantics_unresolved
            && !self.conditional_shell_termination
            && self
                .effects
                .iter()
                .any(|effect| effect.kind == EffectKind::TerminateCurrentShell)
    }

    pub fn is_auxiliary_input_slot(&self, slot: &str) -> bool {
        self.auxiliary_input_slots()
            .any(|name| name.as_str() == slot)
    }
    pub fn auxiliary_input_slots(&self) -> impl Iterator<Item = &SlotName> {
        self.effects
            .iter()
            .filter_map(|effect| match (&effect.kind, &effect.target) {
                (
                    EffectKind::ConsumeAuxiliaryValue | EffectKind::ConsumeAuxiliaryEnvironment,
                    EffectTarget::Slot(name),
                ) => Some(name),
                _ => None,
            })
            .chain(self.bound_parameters.iter().filter_map(|p| {
                matches!(
                    p.semantic,
                    SemanticType::Path(PathSemantic {
                        purpose: Some(PathPurpose::AuxiliaryInput),
                        ..
                    })
                )
                .then_some(&p.name)
            }))
    }
    pub fn new(command_name: CommandName, form_id: FormId) -> Self {
        Self {
            configured_execution_sources: Vec::new(),
            configured_inputs: Vec::new(),
            native_configuration_resolved: false,
            native_argv_effect_envelope: None,
            archive_extraction: None,
            command_name,
            subcommand_path: Vec::new(),
            form_id,
            stream_contract: None,
            stdout_growth: None,
            ordinary_native_lookup: false,
            find_name_glob_root: None,
            stdout_growth_complete: false,
            stdout_records: None,
            stdout_scalar: None,
            stdout_scalar_inputs: Vec::new(),
            stdout_scalar_complete: false,
            bound_parameters: Vec::new(),
            argument_regions: Vec::new(),
            payload_projections: Vec::new(),
            bound_implicit_inputs: Vec::new(),
            applied_modifiers: Vec::new(),
            modifier_parameter_flags: Vec::new(),
            owned_option_flags: Vec::new(),
            effects: Vec::new(),
            residuals: Vec::new(),
            bound_path_lists: std::collections::BTreeMap::new(),
            archive_outputs: BTreeMap::new(),
            operation_semantics_unresolved: false,
            conditional_shell_termination: false,
        }
    }

    pub fn with_bound_parameter(mut self, bound_parameter: BoundParameter) -> Self {
        self.bound_parameters.push(bound_parameter);
        self
    }

    pub fn with_subcommand_path(mut self, path: Vec<String>) -> Self {
        self.subcommand_path = path;
        self
    }

    pub fn with_bound_implicit_input(mut self, bound_implicit_input: BoundImplicitInput) -> Self {
        self.bound_implicit_inputs.push(bound_implicit_input);
        self
    }

    pub fn with_modifier(mut self, modifier_id: ModifierId) -> Self {
        self.applied_modifiers.push(modifier_id);
        self
    }

    pub fn with_effect(mut self, effect: Effect) -> Self {
        self.effects.push(effect);
        self
    }

    pub fn with_residual(mut self, residual: Residual) -> Self {
        self.residuals.push(residual);
        self
    }
}

/// Expansion rules for source words; independent of their lexical quoting.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WordContext {
    #[default]
    ShellArgument,
    Scalar,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandProfile {
    pub word_context: WordContext,
    pub identity: CommandIdentity,
    pub trust: ProfileTrustMetadata,
    pub argument_files: Vec<ArgumentFileRule>,
    pub environment_inputs: Vec<EnvironmentInput>,
    pub option_environment: Option<OptionEnvironment>,
    /// Deterministic native stdout for the registered single-path grammar.
    pub native_path_stdout: Option<crate::NativePathStdout>,
    pub archive_extraction: Option<ArchiveExtraction>,
    pub implicit_config_files: Vec<ImplicitConfigFile>,
    pub configuration_files: Option<ConfigurationFileContract>,
    pub native_configuration: Option<NativeConfigurationSyntax>,
    /// Opt-in native variable destinations, resolved in their actual lookup domain.
    pub native_variable_writes: Option<NativeVariableWrites>,
    pub argument_regions: Vec<ArgumentRegion>,
    /// Opt-in finite outer control vocabulary. Unknown dash words are invalid
    /// in the tool, not new actions. Valid but unmodeled controls stay opaque.
    pub argument_control_vocabulary: Option<ArgumentControlVocabulary>,
    /// Declared uncertainty effects, retained when no complete form can bind.
    pub selection_failure_effects: Vec<Effect>,
    /// Opt in to operation uncertainty for failed selection or binding residuals.
    /// The action is supplied by ResolvePolicy, not by the Profile.
    pub opaque_on_unresolved: bool,
    /// Complete native control vocabulary only queries/reads/formats data.
    /// Unknown argv ownership remains a residual, not unknown operation risk.
    pub read_only_control_surface: bool,
    /// Reviewed total native argv contract: no mode introduces indirect argument
    /// files, configuration or execution. Symbolic tails retain unknown reads.
    pub native_argv_effect_envelope: Option<caushell_types::NativeArgvEffectEnvelope>,
    pub forms: Vec<Form>,
    pub modifiers: Vec<Modifier>,
    pub option_scope: OptionScopePolicy,
    pub option_matching: OptionMatchingPolicy,
    pub option_prefixes: OptionPrefixPolicy,
    /// Root-scope option words that win over short-cluster decoding. These
    /// names must also be declared by modifiers; operands keep their grammar.
    pub exact_option_words: Vec<FlagName>,
    /// Opt-in flat leading grammar: after the first positional, recognize only
    /// these complete option names (and their declared attached operands).
    pub trailing_option_words: Vec<FlagName>,
    /// A standalone trailing minus in the leading option phase is inert
    /// immediately before an exact non-option operand.
    pub dash_dash_before_operand: bool,
    /// Opt-in full-word operand grammar for words beginning with an option
    /// prefix. Tested before option decoding; it does not rewrite argv.
    pub option_operand_matcher: Option<OptionOperandMatcher>,
    pub subcommands: Option<SubcommandTree>,
    pub dispatch_overrides: Vec<DispatchOverride>,
    pub extensions: ExtensionMap,
}

/// Depth zero precedes root dispatch; each selected subcommand adds one.
/// Only the first argv word at that boundary can select these forms.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DispatchOverride {
    pub subcommand_depth: usize,
    /// Empty applies at every path of this depth; entries use canonical names.
    pub subcommand_paths: Vec<Vec<String>>,
    pub first_arguments: Vec<String>,
    pub forms: Vec<Form>,
    pub modifiers: Vec<Modifier>,
    pub option_scope: OptionScopePolicy,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArgumentRegion {
    pub id: String,
    pub start_flags: Vec<String>,
    pub terminators: Vec<ArgumentRegionTerminator>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArgumentRegionTerminator {
    pub value: String,
    pub preceding: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArgumentControlVocabulary {
    pub unmodeled_words: Vec<String>,
    pub unmodeled_short_clusters: Vec<String>,
    /// Exact-name grammars may opt into clusters of declared operand-free flags.
    pub operand_free_short_clusters: Vec<String>,
    /// Recognized controls after which new positional words are invalid.
    pub positional_boundary_words: Vec<String>,
    /// A plain positional directly after an action is rejected during parse.
    pub rejects_positionals_after_action: bool,
}

impl CommandProfile {
    pub fn new(name: &str) -> Self {
        Self {
            word_context: WordContext::default(),
            identity: CommandIdentity::new(name),
            trust: ProfileTrustMetadata::default(),
            argument_files: Vec::new(),
            environment_inputs: Vec::new(),
            option_environment: None,
            native_path_stdout: None,
            archive_extraction: None,
            implicit_config_files: Vec::new(),
            configuration_files: None,
            native_configuration: None,
            native_variable_writes: None,
            argument_regions: Vec::new(),
            argument_control_vocabulary: None,
            selection_failure_effects: Vec::new(),
            opaque_on_unresolved: false,
            read_only_control_surface: false,
            native_argv_effect_envelope: None,
            forms: Vec::new(),
            modifiers: Vec::new(),
            option_scope: OptionScopePolicy::default(),
            option_matching: OptionMatchingPolicy::default(),
            option_prefixes: OptionPrefixPolicy::default(),
            exact_option_words: Vec::new(),
            trailing_option_words: Vec::new(),
            dash_dash_before_operand: false,
            option_operand_matcher: None,
            subcommands: None,
            dispatch_overrides: Vec::new(),
            extensions: ExtensionMap::new(),
        }
    }

    pub fn alias(mut self, name: &str) -> Self {
        self.identity.aliases.push(CommandName::new(name));
        self
    }

    pub fn with_form(mut self, form: Form) -> Self {
        self.forms.push(form);
        self
    }

    pub fn with_modifier(mut self, modifier: Modifier) -> Self {
        self.modifiers.push(modifier);
        self
    }

    pub fn with_option_scope(mut self, policy: OptionScopePolicy) -> Self {
        self.option_scope = policy;
        self
    }

    pub fn with_option_matching(mut self, policy: OptionMatchingPolicy) -> Self {
        self.option_matching = policy;
        self
    }

    pub fn with_option_prefixes(mut self, policy: OptionPrefixPolicy) -> Self {
        self.option_prefixes = policy;
        self
    }

    pub fn primary_name(&self) -> &str {
        self.identity.canonical_name.as_str()
    }

    pub fn matches_name(&self, name: &str) -> bool {
        if self.identity.module_only {
            return false;
        }
        self.identity.canonical_name.as_str() == name
            || self
                .identity
                .aliases
                .iter()
                .any(|candidate| candidate.as_str() == name)
    }
}

/// Ordered first-readable file search performed before ordinary option parsing.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImplicitConfigFile {
    pub id: String,
    pub sources: Vec<ImplicitConfigSource>,
    #[serde(default)]
    pub disabled_by_first_argument: FirstArgumentDisable,
    /// The loader reads the input before this invocation can write to it.
    #[serde(default)]
    pub before_command_effects: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfigurationFileContract {
    pub syntax: ConfigurationSyntax,
    pub modifier: String,
    pub operand: String,
    pub implicit_search: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfigurationSyntax {
    Curl,
    Apt,
    Rspec,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NativeConfigurationSyntax {
    Pip,
    Git,
    Wget,
    Bundler,
    Rake,
    Maven,
    Cargo,
    Bison,
    Go,
    Npx,
    NodeTestSnapshots,
    Pnpm,
    Yarn,
    Javac,
    Rubocop,
    Phpunit,
    Cucumber,
    #[serde(rename = "ctest")]
    CTest,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct FirstArgumentDisable {
    pub words: Vec<String>,
    pub prefixes: Vec<String>,
    pub case_insensitive_words: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ImplicitConfigSource {
    EnvironmentDirectory {
        name: String,
        suffix: String,
        /// Skip this fallback when the named directory is known and nonempty.
        #[serde(default)]
        unless_environment_set: Option<String>,
    },
    AccountHome {
        suffix: String,
    },
    /// Startup input relative to the directory inherited by the process.
    WorkingDirectory {
        suffix: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArgumentFileRule {
    pub prefix: String,
    /// Unknown targets: never reinterpret a response file as shell code.
    pub possible_effects: Vec<EffectKind>,
}

#[cfg(test)]
mod tests {
    use super::{
        ArgumentBindingSource, BoundImplicitInput, BoundInvocation, BoundParameter, BoundValue,
        CommandName, CommandProfile, CommandRefSemantic, DispatchKind, Effect, EffectKind,
        FlagName, Form, FormId, ImplicitInputSource, Modifier, ModifierId, Parameter, PathPurpose,
        PathRole, PathSemantic, PayloadLanguage, PayloadSemantic, PayloadSource,
        PositionalBindingSource, Residual, ResidualKind, ResidualSurface, SelectorPredicate,
        SemanticType, SlotName, StructuredValueContext, StructuredValueSemantic,
    };
    use caushell_parse::SourceSpan;

    fn empty_span() -> SourceSpan {
        SourceSpan {
            start_byte: 0,
            end_byte: 0,
            start_row: 0,
            start_column: 0,
            end_row: 0,
            end_column: 0,
        }
    }

    #[test]
    fn bound_tilde_expansion_uses_word_origin_not_option_operand_text() {
        let flag_span = empty_span();
        let positional = BoundValue::argument(
            "~/out",
            false,
            flag_span.clone(),
            ArgumentBindingSource::RemainingArg,
        );
        assert!(positional.allows_shell_tilde_expansion());
        let inline = BoundValue::argument(
            "~/out",
            false,
            flag_span.clone(),
            ArgumentBindingSource::FollowingFlag {
                flag_name: FlagName::new("--output"),
                flag_span: flag_span.clone(),
            },
        );
        assert!(inline.is_attached_option_operand());
        assert!(!inline.allows_shell_tilde_expansion());
        let modifier = BoundValue::argument(
            "~/out",
            false,
            flag_span.clone(),
            ArgumentBindingSource::MatchedModifierFlag {
                modifier_id: ModifierId::new("output"),
                flag_name: FlagName::new("-o"),
                flag_span: flag_span.clone(),
            },
        );
        assert!(modifier.is_attached_option_operand());
        assert!(!modifier.allows_shell_tilde_expansion());
        let mut next_span = empty_span();
        next_span.start_byte = 10;
        next_span.end_byte = 15;
        let separate = BoundValue::argument(
            "~/out",
            false,
            next_span,
            ArgumentBindingSource::FollowingFlag {
                flag_name: FlagName::new("--output"),
                flag_span,
            },
        );
        assert!(!separate.is_attached_option_operand());
        assert!(separate.allows_shell_tilde_expansion());
        for (prefix, expands) in [
            ("--output=", false),
            ("-D", false),
            ("of=", true),
            ("", true),
        ] {
            let value = BoundValue::argument(
                "~/out",
                false,
                empty_span(),
                ArgumentBindingSource::ArgumentPrefix {
                    prefix: prefix.into(),
                },
            );
            assert_eq!(value.allows_shell_tilde_expansion(), expands, "{prefix}");
        }
        for value in [
            positional
                .clone()
                .with_materialization(super::BoundArgumentMaterialization::RuntimeData),
            positional.clone().with_materialization(
                super::BoundArgumentMaterialization::ResolvedExactScalar {
                    variable_name: "p".into(),
                },
            ),
            positional.with_materialization(
                super::BoundArgumentMaterialization::ResolvedRuntimeProduced {
                    variable_name: "p".into(),
                },
            ),
            BoundValue::argument(
                "~/out",
                true,
                empty_span(),
                ArgumentBindingSource::RemainingArg,
            ),
            BoundValue::argument(
                r"\~/out",
                false,
                empty_span(),
                ArgumentBindingSource::RemainingArg,
            ),
        ] {
            assert!(!value.allows_shell_tilde_expansion(), "{value:?}");
        }
    }

    #[test]
    fn command_profile_matches_primary_name_and_alias() {
        let profile = CommandProfile::new("bash").alias("sh-compatible");

        assert!(profile.matches_name("bash"));
        assert!(profile.matches_name("sh-compatible"));
        assert!(!profile.matches_name("dash"));
    }

    #[test]
    fn form_can_hold_selector_and_typed_parameters() {
        let form = Form::new("script_file")
            .with_selector_predicate(SelectorPredicate::LacksFlag(FlagName::new("-c")))
            .with_selector_predicate(SelectorPredicate::LacksFlag(FlagName::new("-s")))
            .with_selector_predicate(SelectorPredicate::HasPositionalAt(0))
            .with_remaining_selector_predicate(SelectorPredicate::NoPositionalArgs)
            .with_parameter(Parameter::new(
                "script_path",
                SemanticType::Path(PathSemantic {
                    role: PathRole::Read,
                    purpose: Some(PathPurpose::ScriptSource),
                }),
                super::BindingSpec::NextPositional,
            ));

        assert_eq!(form.id.as_str(), "script_file");
        match &form.selector {
            super::SelectorExpr::All(items) => assert_eq!(items.len(), 3),
            other => panic!("unexpected selector shape: {other:?}"),
        }
        match &form.remaining_selector {
            super::SelectorExpr::All(items) => assert_eq!(items.len(), 1),
            other => panic!("unexpected remaining selector shape: {other:?}"),
        }
        assert_eq!(form.parameters.len(), 1);
    }

    #[test]
    fn bound_invocation_collects_effects_and_residuals() {
        let invocation =
            BoundInvocation::new(CommandName::new("bash"), FormId::new("command_string"))
                .with_bound_parameter(
                    BoundParameter::new(
                        SlotName::new("payload"),
                        SemanticType::Payload(PayloadSemantic {
                            language: PayloadLanguage::Bash,
                            source: PayloadSource::InlineString,
                            recursive: true,
                        }),
                    )
                    .with_value(BoundValue::argument(
                        "echo ok",
                        true,
                        empty_span(),
                        ArgumentBindingSource::FollowingFlag {
                            flag_name: FlagName::new("-c"),
                            flag_span: empty_span(),
                        },
                    )),
                )
                .with_modifier(ModifierId::new("rcfile"))
                .with_effect(Effect::new(EffectKind::ExecutePayload).for_slot("payload"))
                .with_residual(
                    Residual::new(
                        ResidualKind::DynamicExpansion,
                        ResidualSurface::Payload,
                        "payload comes from session dynamic reference",
                    )
                    .for_slot("payload"),
                );

        assert_eq!(invocation.command_name.as_str(), "bash");
        assert_eq!(invocation.form_id.as_str(), "command_string");
        assert_eq!(invocation.bound_parameters.len(), 1);
        assert_eq!(invocation.applied_modifiers.len(), 1);
        assert_eq!(invocation.effects.len(), 1);
        assert_eq!(invocation.residuals.len(), 1);
    }

    #[test]
    fn bound_invocation_can_hold_bound_implicit_input() {
        let invocation = BoundInvocation::new(CommandName::new("bash"), FormId::new("interactive"))
            .with_bound_implicit_input(BoundImplicitInput::new(
                ImplicitInputSource::InteractiveSession,
                SemanticType::Payload(PayloadSemantic {
                    language: PayloadLanguage::Bash,
                    source: PayloadSource::Interactive,
                    recursive: true,
                }),
            ));

        assert_eq!(invocation.command_name.as_str(), "bash");
        assert_eq!(invocation.form_id.as_str(), "interactive");
        assert_eq!(invocation.bound_implicit_inputs.len(), 1);
    }

    #[test]
    fn bound_parameter_can_hold_implicit_input() {
        let parameter = BoundParameter::new(
            SlotName::new("payload"),
            SemanticType::Payload(PayloadSemantic {
                language: PayloadLanguage::Bash,
                source: PayloadSource::Interactive,
                recursive: true,
            }),
        )
        .with_value(BoundValue::implicit_input(
            ImplicitInputSource::InteractiveSession,
        ));

        assert_eq!(parameter.name.as_str(), "payload");
        assert_eq!(parameter.values.len(), 1);
    }

    #[test]
    fn bound_parameter_can_hold_argument_binding_source() {
        let parameter = BoundParameter::new(
            SlotName::new("script_path"),
            SemanticType::Path(PathSemantic {
                role: PathRole::Read,
                purpose: Some(PathPurpose::ScriptSource),
            }),
        )
        .with_value(BoundValue::argument(
            "./scripts/build.sh",
            false,
            empty_span(),
            ArgumentBindingSource::Positional {
                kind: PositionalBindingSource::NextPositional,
            },
        ));

        match &parameter.values[0] {
            BoundValue::Argument { binding_source, .. } => {
                assert_eq!(
                    binding_source,
                    &ArgumentBindingSource::Positional {
                        kind: PositionalBindingSource::NextPositional,
                    }
                );
            }
            other => panic!("expected argument bound value, got {other:?}"),
        }
    }

    #[test]
    fn modifier_can_hold_matcher_parameters_and_effects() {
        let modifier = Modifier::new("rcfile")
            .with_flag_name("--rcfile")
            .with_parameter(Parameter::new(
                "startup_config",
                SemanticType::Path(PathSemantic {
                    role: PathRole::Config,
                    purpose: Some(PathPurpose::StartupConfig),
                }),
                super::BindingSpec::FollowingMatchedFlag {
                    operand_mode: super::FlagOperandMode::NextArg,
                },
            ))
            .with_effect(Effect::new(EffectKind::LoadConfig).for_slot("startup_config"));

        assert_eq!(modifier.id.as_str(), "rcfile");
        assert_eq!(modifier.matcher.flag_names().len(), 1);
        assert_eq!(modifier.matcher.flag_names()[0].as_str(), "--rcfile");
        assert_eq!(modifier.parameters.len(), 1);
        assert_eq!(modifier.effects.len(), 1);
    }

    #[test]
    fn semantic_type_covers_command_ref_and_structured_value() {
        let command_ref = SemanticType::CommandRef(CommandRefSemantic {
            dispatch: DispatchKind::WrapperCommand,
        });
        let structured = SemanticType::StructuredValue(StructuredValueSemantic {
            context: StructuredValueContext::EnvAssignment,
        });

        match command_ref {
            SemanticType::CommandRef(semantic) => {
                assert_eq!(semantic.dispatch, DispatchKind::WrapperCommand);
            }
            other => panic!("unexpected semantic type: {other:?}"),
        }

        match structured {
            SemanticType::StructuredValue(semantic) => {
                assert_eq!(semantic.context, StructuredValueContext::EnvAssignment);
            }
            other => panic!("unexpected semantic type: {other:?}"),
        }
    }
}

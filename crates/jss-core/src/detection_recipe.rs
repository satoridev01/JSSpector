//! Repository-neutral recipes that extend static discovery with reviewed model capabilities.
//!
//! Recipes are data, never executable source.  The frontend may install only recipes whose
//! maturity is earned from evidence and whose capability maps to an allowlisted taint-model
//! operation.  Even then, the ordinary AST walker must prove the structural and data-flow
//! predicates before it can create a candidate finding.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

const ID_BYTES: usize = 8;
const MAX_LIST: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DetectionRecipe {
    pub schema_version: u8,
    pub id: String,
    pub kind: RecipeKind,
    pub capability: Capability,
    #[serde(default)]
    pub predicates: Vec<Predicate>,
    pub maturity: Maturity,
    #[serde(default)]
    pub evidence: Evidence,
    #[serde(default)]
    pub quarantined: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RecipeKind {
    Detection,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Maturity {
    Guidance,
    Candidate,
    Stable,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Evidence {
    #[serde(default)]
    pub peer_reviewed: bool,
    #[serde(default)]
    pub positive_fixtures: u32,
    #[serde(default)]
    pub negative_fixtures: u32,
    #[serde(default)]
    pub independent_shapes: u32,
    #[serde(default)]
    pub holdout_passes: u32,
    #[serde(default)]
    pub false_matches: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case", deny_unknown_fields)]
pub enum Capability {
    Source(SourceCapability),
    Sink(SinkCapability),
    Propagator(PropagatorCapability),
    Sanitizer(SanitizerCapability),
    NegativeGuard(NegativeGuardCapability),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "shape", rename_all = "kebab-case", deny_unknown_fields)]
pub enum SourceCapability {
    MemberRead {
        object: String,
        property: String,
        source_kind: String,
        #[serde(default)]
        fixed_start: bool,
    },
    CallResult {
        method: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        module_family: Option<String>,
        #[serde(default)]
        via: Vec<String>,
        source_kind: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SinkCapability {
    pub locator: SinkLocator,
    pub class: RecipeClass,
    pub severity: RecipeSeverity,
    pub argument: ArgumentShape,
    #[serde(default)]
    pub requires_packages: Vec<String>,
    #[serde(default)]
    pub ignore_source_kinds: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "shape", rename_all = "kebab-case", deny_unknown_fields)]
pub enum SinkLocator {
    ModuleExport {
        module_family: String,
        export: String,
    },
    GlobalCall {
        name: String,
    },
    MethodCall {
        name: String,
    },
    Assignment {
        target: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "shape", content = "index", rename_all = "kebab-case")]
pub enum ArgumentShape {
    Tainted(usize),
    BuiltString(usize),
    UrlPrefix(usize),
    Html(usize),
    Markup(usize),
    Object(usize),
    Fragment(usize),
    AttackerChosenStart(usize),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "shape", rename_all = "kebab-case", deny_unknown_fields)]
pub enum PropagatorCapability {
    GlobalCall {
        name: String,
        output: PropagatedValue,
    },
    MethodCall {
        name: String,
        mode: MethodPropagation,
    },
    ModuleCall {
        api: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PropagatedValue {
    Scalar,
    ObjectPossible,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum MethodPropagation {
    Argument,
    BuildString,
    ReceiverRead,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "shape", rename_all = "kebab-case", deny_unknown_fields)]
pub enum SanitizerCapability {
    CallResult {
        name: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        class: Option<RecipeClass>,
    },
    GuardCall {
        name: String,
    },
    ReceiverGuard {
        method: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "shape", rename_all = "kebab-case", deny_unknown_fields)]
pub enum NegativeGuardCapability {
    RequirePackage {
        sink: SinkLocator,
        package: String,
    },
    IgnoreSourceKind {
        sink: SinkLocator,
        source_kind: String,
    },
    ConfinedByOption {
        sink: SinkLocator,
        option: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case", deny_unknown_fields)]
pub enum Predicate {
    ExactCall,
    ExactAssignment,
    ExactMemberRead,
    TaintedArgument { index: usize },
    TaintedInput,
    DominatesSink,
    DependencyPresent { package: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RecipeClass {
    CommandInjection,
    CodeInjection,
    SqlInjection,
    NosqlInjection,
    PathTraversal,
    Ssrf,
    Xss,
    PrototypePollution,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RecipeSeverity {
    Critical,
    High,
    Medium,
    Low,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Compatibility {
    V2(DetectionRecipe),
    GuidanceOnly { schema_version: u64 },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ValidationError {
    SchemaVersion,
    CanonicalId,
    Privacy(String),
    Predicates,
    MaturityNotEarned,
    Quarantined,
}

impl DetectionRecipe {
    /// Content-derived identity. Promotion counters and maturity do not change capability identity.
    pub fn canonical_id(&self) -> String {
        #[derive(Serialize)]
        struct Identity<'a> {
            schema_version: u8,
            kind: RecipeKind,
            capability: &'a Capability,
            predicates: &'a [Predicate],
        }
        let canonical = serde_json::to_value(&Identity {
            schema_version: self.schema_version,
            kind: self.kind,
            capability: &self.capability,
            predicates: &self.predicates,
        })
        .unwrap_or_default();
        // `serde_json::Map` is key-sorted without the preserve_order feature, so this identity is
        // stable across field ordering in the source document and matches the governance CLI.
        let bytes = serde_json::to_vec(&canonical).unwrap_or_default();
        Sha256::digest(bytes)
            .get(..ID_BYTES)
            .unwrap_or_default()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    }

    pub fn validate(&self) -> Result<(), ValidationError> {
        if self.schema_version != 2 || self.kind != RecipeKind::Detection {
            return Err(ValidationError::SchemaVersion);
        }
        if self.id != self.canonical_id() {
            return Err(ValidationError::CanonicalId);
        }
        if self.quarantined {
            return Err(ValidationError::Quarantined);
        }
        validate_capability(&self.capability)?;
        if self.predicates.is_empty()
            || self.predicates.len() > MAX_LIST
            || !predicates_fit(&self.capability, &self.predicates)
        {
            return Err(ValidationError::Predicates);
        }
        if self.maturity > self.earned_maturity() {
            return Err(ValidationError::MaturityNotEarned);
        }
        Ok(())
    }

    pub fn earned_maturity(&self) -> Maturity {
        if self.evidence.peer_reviewed
            && self.evidence.positive_fixtures > 0
            && self.evidence.negative_fixtures > 0
            && self.evidence.independent_shapes >= 2
            && self.evidence.holdout_passes > 0
            && self.evidence.false_matches == 0
        {
            Maturity::Stable
        } else if self.evidence.peer_reviewed
            && self.evidence.positive_fixtures > 0
            && self.evidence.negative_fixtures > 0
            && self.evidence.false_matches == 0
        {
            Maturity::Candidate
        } else {
            Maturity::Guidance
        }
    }

    /// Only stable, non-quarantined recipes may change the frontend model.
    pub fn executable(&self) -> bool {
        self.maturity == Maturity::Stable && self.validate().is_ok()
    }

    /// Detection recipes did not exist before schema v2. Older documents remain guidance-only.
    pub fn load_compatible(text: &str) -> Result<Compatibility, String> {
        let value: serde_json::Value = serde_json::from_str(text).map_err(|e| e.to_string())?;
        let version = value
            .get("schema_version")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(1);
        if version < 2 {
            return Ok(Compatibility::GuidanceOnly {
                schema_version: version,
            });
        }
        if version > 2 {
            return Err(format!("unsupported detection recipe schema {version}"));
        }
        serde_json::from_value(value)
            .map(Compatibility::V2)
            .map_err(|e| e.to_string())
    }
}

fn predicates_fit(capability: &Capability, predicates: &[Predicate]) -> bool {
    match capability {
        Capability::Source(SourceCapability::MemberRead { .. }) => predicates
            .iter()
            .any(|p| matches!(p, Predicate::ExactMemberRead)),
        Capability::Source(SourceCapability::CallResult { .. }) => {
            predicates.iter().any(|p| matches!(p, Predicate::ExactCall))
        }
        Capability::Sink(sink) => {
            let index = sink.argument.index();
            exact_sink_predicate(&sink.locator, predicates)
                && predicates.iter().any(
                    |p| matches!(p, Predicate::TaintedArgument { index: n } if *n == index),
                )
                && sink.requires_packages.iter().all(|package| {
                    predicates.iter().any(
                        |p| matches!(p, Predicate::DependencyPresent { package: p } if p == package),
                    )
                })
        }
        Capability::Propagator(_) | Capability::Sanitizer(_) => {
            predicates.iter().any(|p| matches!(p, Predicate::ExactCall))
                && predicates
                    .iter()
                    .any(|p| matches!(p, Predicate::TaintedInput))
        }
        Capability::NegativeGuard(guard) => {
            let locator = match guard {
                NegativeGuardCapability::RequirePackage { sink, .. }
                | NegativeGuardCapability::IgnoreSourceKind { sink, .. }
                | NegativeGuardCapability::ConfinedByOption { sink, .. } => sink,
            };
            exact_sink_predicate(locator, predicates)
                && predicates
                    .iter()
                    .any(|p| matches!(p, Predicate::DominatesSink))
        }
    }
}

fn exact_sink_predicate(locator: &SinkLocator, predicates: &[Predicate]) -> bool {
    match locator {
        SinkLocator::Assignment { .. } => predicates
            .iter()
            .any(|p| matches!(p, Predicate::ExactAssignment)),
        _ => predicates.iter().any(|p| matches!(p, Predicate::ExactCall)),
    }
}

impl ArgumentShape {
    pub fn index(self) -> usize {
        match self {
            Self::Tainted(n)
            | Self::BuiltString(n)
            | Self::UrlPrefix(n)
            | Self::Html(n)
            | Self::Markup(n)
            | Self::Object(n)
            | Self::Fragment(n)
            | Self::AttackerChosenStart(n) => n,
        }
    }
}

fn validate_capability(capability: &Capability) -> Result<(), ValidationError> {
    let symbol = |value: &str| {
        if safe_symbol(value) {
            Ok(())
        } else {
            Err(ValidationError::Privacy(value.to_owned()))
        }
    };
    let package = |value: &str| {
        if safe_package(value) {
            Ok(())
        } else {
            Err(ValidationError::Privacy(value.to_owned()))
        }
    };
    match capability {
        Capability::Source(SourceCapability::MemberRead {
            object,
            property,
            source_kind,
            ..
        }) => {
            symbol(object)?;
            symbol(property)?;
            symbol(source_kind)
        }
        Capability::Source(SourceCapability::CallResult {
            method,
            module_family,
            via,
            source_kind,
        }) => {
            symbol(method)?;
            if let Some(module) = module_family {
                symbol(module)?;
            }
            bounded(via)?;
            for item in via {
                symbol(item)?;
            }
            symbol(source_kind)
        }
        Capability::Sink(sink) => {
            validate_locator(&sink.locator)?;
            bounded(&sink.requires_packages)?;
            bounded(&sink.ignore_source_kinds)?;
            for item in &sink.requires_packages {
                package(item)?;
            }
            for item in &sink.ignore_source_kinds {
                symbol(item)?;
            }
            Ok(())
        }
        Capability::Propagator(value) => match value {
            PropagatorCapability::GlobalCall { name, .. }
            | PropagatorCapability::MethodCall { name, .. } => symbol(name),
            PropagatorCapability::ModuleCall { api } => symbol(api),
        },
        Capability::Sanitizer(value) => match value {
            SanitizerCapability::CallResult { name, .. }
            | SanitizerCapability::GuardCall { name }
            | SanitizerCapability::ReceiverGuard { method: name } => symbol(name),
        },
        Capability::NegativeGuard(value) => match value {
            NegativeGuardCapability::RequirePackage { sink, package: p } => {
                validate_locator(sink)?;
                package(p)
            }
            NegativeGuardCapability::IgnoreSourceKind { sink, source_kind } => {
                validate_locator(sink)?;
                symbol(source_kind)
            }
            NegativeGuardCapability::ConfinedByOption { sink, option } => {
                validate_locator(sink)?;
                symbol(option)
            }
        },
    }
}

fn validate_locator(locator: &SinkLocator) -> Result<(), ValidationError> {
    match locator {
        SinkLocator::ModuleExport {
            module_family,
            export,
        } => {
            if safe_symbol(module_family) && (export.is_empty() || safe_symbol(export)) {
                Ok(())
            } else {
                Err(ValidationError::Privacy(format!(
                    "{module_family}.{export}"
                )))
            }
        }
        SinkLocator::GlobalCall { name }
        | SinkLocator::MethodCall { name }
        | SinkLocator::Assignment { target: name }
            if safe_symbol(name) =>
        {
            Ok(())
        }
        other => Err(ValidationError::Privacy(format!("{other:?}"))),
    }
}

fn bounded<T>(values: &[T]) -> Result<(), ValidationError> {
    (values.len() <= MAX_LIST)
        .then_some(())
        .ok_or_else(|| ValidationError::Privacy("too many values".to_owned()))
}

fn safe_symbol(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 96
        && !value.contains("..")
        && !value.contains("//")
        && !value.contains('@')
        && !value.contains(':')
        && value.split('.').all(|part| {
            !part.is_empty()
                && part.len() <= 48
                && part.chars().enumerate().all(|(i, c)| {
                    c == '_'
                        || c == '$'
                        || c.is_ascii_alphanumeric() && (i > 0 || !c.is_ascii_digit())
                })
        })
}

fn safe_package(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && !value.contains("..")
        && !value.contains("://")
        && !value.starts_with('.')
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '@' | '/' | '-' | '_' | '.'))
        && value.matches('/').count() <= usize::from(value.starts_with('@'))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stable_sink() -> DetectionRecipe {
        let mut recipe = DetectionRecipe {
            schema_version: 2,
            id: String::new(),
            kind: RecipeKind::Detection,
            capability: Capability::Sink(SinkCapability {
                locator: SinkLocator::MethodCall {
                    name: "renderUnsafe".to_owned(),
                },
                class: RecipeClass::Xss,
                severity: RecipeSeverity::High,
                argument: ArgumentShape::Html(0),
                requires_packages: vec!["safe-public-package".to_owned()],
                ignore_source_kinds: Vec::new(),
            }),
            predicates: vec![
                Predicate::ExactCall,
                Predicate::TaintedArgument { index: 0 },
                Predicate::DependencyPresent {
                    package: "safe-public-package".to_owned(),
                },
            ],
            maturity: Maturity::Stable,
            evidence: Evidence {
                peer_reviewed: true,
                positive_fixtures: 2,
                negative_fixtures: 3,
                independent_shapes: 2,
                holdout_passes: 1,
                false_matches: 0,
            },
            quarantined: false,
        };
        recipe.id = recipe.canonical_id();
        recipe
    }

    #[test]
    fn stable_recipe_needs_structural_flow_predicates_and_evidence() {
        let recipe = stable_sink();
        assert!(recipe.executable());
        assert_eq!(recipe.id.len(), 16);

        let mut textual_only = recipe.clone();
        textual_only.predicates = vec![Predicate::ExactCall];
        textual_only.id = textual_only.canonical_id();
        assert_eq!(textual_only.validate(), Err(ValidationError::Predicates));

        let mut unearned = recipe.clone();
        unearned.evidence.independent_shapes = 1;
        assert_eq!(unearned.validate(), Err(ValidationError::MaturityNotEarned));
    }

    #[test]
    fn quarantine_and_privacy_are_fail_closed() {
        let mut recipe = stable_sink();
        recipe.quarantined = true;
        assert_eq!(recipe.validate(), Err(ValidationError::Quarantined));

        let mut leaked = stable_sink();
        let Capability::Sink(sink) = &mut leaked.capability else {
            unreachable!()
        };
        sink.locator = SinkLocator::MethodCall {
            name: "https://github.com/owner/repo".to_owned(),
        };
        leaked.id = leaked.canonical_id();
        assert!(matches!(
            leaked.validate(),
            Err(ValidationError::Privacy(_))
        ));
    }

    #[test]
    fn missing_and_v1_corpora_are_compatible_guidance() {
        let old = DetectionRecipe::load_compatible(r#"{"schema_version":1,"name":"old"}"#).unwrap();
        assert_eq!(old, Compatibility::GuidanceOnly { schema_version: 1 });
    }
}

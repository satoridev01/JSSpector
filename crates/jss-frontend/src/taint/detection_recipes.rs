//! Installs mature detection recipes into the existing AST/data-flow model.
//!
//! The recipe schema cannot supply code or matching expressions.  Every capability below maps to
//! an operation the walker already implements.  Consequently a sink recipe still needs an exact
//! AST call/assignment and a tainted argument before a normal candidate finding exists.

use jss_core::detection_recipe::{
    ArgumentShape, Capability, Compatibility, DetectionRecipe, MethodPropagation, PropagatedValue,
    PropagatorCapability, RecipeClass, RecipeSeverity, SanitizerCapability, SourceCapability,
};
use jss_core::{Severity, VulnClass};

use super::models::{ArgRule, MemberSource, Model, ResultSource, Sink};

include!(concat!(env!("OUT_DIR"), "/embedded_detection_store.rs"));

pub(super) fn builtins() -> (Vec<DetectionRecipe>, Vec<String>) {
    if std::env::var_os("JSSPECTOR_DISABLE_DETECTION_RECIPES").is_some() {
        return (Vec::new(), Vec::new());
    }
    let mut recipes = Vec::new();
    let mut errors = Vec::new();
    for (name, text) in EMBEDDED_DETECTION_FILES {
        match DetectionRecipe::load_compatible(text) {
            Ok(Compatibility::V2(recipe)) => recipes.push(recipe),
            Ok(Compatibility::GuidanceOnly { .. }) => {}
            Err(error) => errors.push(format!("detection recipe {name}: {error}")),
        }
    }
    (recipes, errors)
}

pub(super) fn apply(model: &mut Model, recipe: &DetectionRecipe) -> Result<(), String> {
    // Quarantine is an operational kill switch, not a corrupt-model condition. Keep the artifact
    // available for audit while ensuring it cannot influence discovery or prevent native packs
    // from loading.
    if recipe.quarantined {
        return Ok(());
    }
    recipe
        .validate()
        .map_err(|error| format!("detection recipe {}: {error:?}", recipe.id))?;
    if !recipe.executable() && !guidance_evaluation_enabled() {
        return Ok(());
    }
    match &recipe.capability {
        Capability::Source(source) => apply_source(model, source),
        Capability::Sink(sink) => {
            let resolved = Sink {
                class: class(sink.class),
                severity: severity(sink.severity),
                args: vec![argument(sink.argument)],
                confined_by: Vec::new(),
                enabled_by: Vec::new(),
                flags: None,
                serving: None,
                named: Vec::new(),
                html_response: false,
                option_keys: Vec::new(),
                escalate: None,
                also: Vec::new(),
                ignore_kinds: sink.ignore_source_kinds.clone(),
                cleared_by: Vec::new(),
                requires: sink.requires_packages.clone(),
                critical_with: Vec::new(),
                response: false,
            };
            model.insert_recipe_sink(&sink.locator, resolved)
        }
        Capability::Propagator(propagator) => {
            apply_propagator(model, propagator);
            Ok(())
        }
        Capability::Sanitizer(sanitizer) => {
            apply_sanitizer(model, sanitizer);
            Ok(())
        }
        Capability::NegativeGuard(guard) => model.apply_recipe_guard(guard),
    }
}

/// Candidate detection capabilities are exercised only by the repository-level A/B harness. The
/// normal scanner still requires stable maturity, and quarantine is checked before this override.
fn guidance_evaluation_enabled() -> bool {
    std::env::var_os("JSSPECTOR_BACKTEST_DETERMINISTIC").is_some()
        && std::env::var_os("JSSPECTOR_EVALUATE_GUIDANCE_RECIPES").is_some()
}

fn apply_source(model: &mut Model, source: &SourceCapability) -> Result<(), String> {
    match source {
        SourceCapability::MemberRead {
            object,
            property,
            source_kind,
            fixed_start,
        } => push_unique(
            &mut model.member_sources,
            MemberSource {
                object: object.clone(),
                property: property.clone(),
                kind: source_kind.clone(),
                fixed_start: *fixed_start,
                part: None,
                needs: None,
            },
            |left, right| {
                left.object == right.object
                    && left.property == right.property
                    && left.kind == right.kind
            },
        ),
        SourceCapability::CallResult {
            method,
            module_family,
            via,
            source_kind,
        } => push_unique(
            &mut model.result_sources,
            ResultSource {
                methods: vec![method.clone()],
                family: module_family.clone(),
                via: via.clone(),
                kind: source_kind.clone(),
            },
            |left, right| {
                left.methods == right.methods
                    && left.family == right.family
                    && left.via == right.via
                    && left.kind == right.kind
            },
        ),
    }
    Ok(())
}

fn apply_propagator(model: &mut Model, propagator: &PropagatorCapability) {
    match propagator {
        PropagatorCapability::GlobalCall { name, output } => match output {
            PropagatedValue::Scalar => push_string(&mut model.pass_globals, name),
            PropagatedValue::ObjectPossible => push_string(&mut model.object_globals, name),
        },
        PropagatorCapability::MethodCall { name, mode } => match mode {
            MethodPropagation::Argument => push_string(&mut model.pass_methods, name),
            MethodPropagation::BuildString => push_string(&mut model.build_methods, name),
            MethodPropagation::ReceiverRead => push_string(&mut model.receiver_reads, name),
        },
        PropagatorCapability::ModuleCall { api } => push_string(&mut model.module_pass, api),
    }
}

fn apply_sanitizer(model: &mut Model, sanitizer: &SanitizerCapability) {
    match sanitizer {
        SanitizerCapability::CallResult { name, class: None } => {
            push_string(&mut model.clearing, name)
        }
        SanitizerCapability::CallResult {
            name,
            class: Some(target),
        } => push_string(
            model
                .scoped_sanitizers
                .entry(class(*target).name().to_owned())
                .or_default(),
            name,
        ),
        SanitizerCapability::GuardCall { name } => push_string(&mut model.validators, name),
        SanitizerCapability::ReceiverGuard { method } => {
            push_string(&mut model.receiver_validators, method)
        }
    }
}

fn argument(value: ArgumentShape) -> ArgRule {
    match value {
        ArgumentShape::Tainted(n) => ArgRule::Any(n),
        ArgumentShape::BuiltString(n) => ArgRule::Built(n),
        ArgumentShape::UrlPrefix(n) => ArgRule::UrlPrefix(n),
        ArgumentShape::Html(n) => ArgRule::Html(n),
        ArgumentShape::Markup(n) => ArgRule::Markup(n),
        ArgumentShape::Object(n) => ArgRule::Object(n),
        ArgumentShape::Fragment(n) => ArgRule::Fragment(n),
        ArgumentShape::AttackerChosenStart(n) => ArgRule::Start(n),
    }
}

fn class(value: RecipeClass) -> VulnClass {
    match value {
        RecipeClass::CommandInjection => VulnClass::CommandInjection,
        RecipeClass::CodeInjection => VulnClass::CodeInjection,
        RecipeClass::SqlInjection => VulnClass::SqlInjection,
        RecipeClass::NosqlInjection => VulnClass::NosqlInjection,
        RecipeClass::PathTraversal => VulnClass::PathTraversal,
        RecipeClass::Ssrf => VulnClass::Ssrf,
        RecipeClass::Xss => VulnClass::Xss,
        RecipeClass::PrototypePollution => VulnClass::PrototypePollution,
    }
}

fn severity(value: RecipeSeverity) -> Severity {
    match value {
        RecipeSeverity::Critical => Severity::Critical,
        RecipeSeverity::High => Severity::High,
        RecipeSeverity::Medium => Severity::Medium,
        RecipeSeverity::Low => Severity::Low,
    }
}

fn push_string(values: &mut Vec<String>, value: &str) {
    if !values.iter().any(|existing| existing == value) {
        values.push(value.to_owned());
    }
}

fn push_unique<T>(values: &mut Vec<T>, value: T, same: impl Fn(&T, &T) -> bool) {
    if !values.iter().any(|existing| same(existing, &value)) {
        values.push(value);
    }
}

#[cfg(test)]
mod tests {
    use jss_core::detection_recipe::{
        Evidence, Maturity, NegativeGuardCapability, Predicate, RecipeKind, SinkCapability,
        SinkLocator,
    };

    use super::*;

    fn stable(capability: Capability, predicates: Vec<Predicate>) -> DetectionRecipe {
        let mut recipe = DetectionRecipe {
            schema_version: 2,
            id: String::new(),
            kind: RecipeKind::Detection,
            capability,
            predicates,
            maturity: Maturity::Stable,
            evidence: Evidence {
                peer_reviewed: true,
                positive_fixtures: 2,
                negative_fixtures: 2,
                independent_shapes: 2,
                holdout_passes: 1,
                false_matches: 0,
            },
            quarantined: false,
        };
        recipe.id = recipe.canonical_id();
        recipe
    }

    fn stable_sink() -> DetectionRecipe {
        stable(
            Capability::Sink(SinkCapability {
                locator: SinkLocator::GlobalCall {
                    name: "recipeDanger".to_owned(),
                },
                class: RecipeClass::CodeInjection,
                severity: RecipeSeverity::High,
                argument: ArgumentShape::BuiltString(0),
                requires_packages: Vec::new(),
                ignore_source_kinds: Vec::new(),
            }),
            vec![
                Predicate::ExactCall,
                Predicate::TaintedArgument { index: 0 },
            ],
        )
    }

    #[test]
    fn stable_sink_matches_exact_positive_and_rejects_near_miss() {
        let mut model = Model::from_packs([]);
        let stable = stable_sink();
        apply(&mut model, &stable).unwrap();
        let installed = model.global_sink("recipeDanger").unwrap();
        assert_eq!(installed.args, vec![ArgRule::Built(0)]);
        assert!(
            model.global_sink("recipeDangerous").is_none(),
            "API names use structural equality, not textual containment"
        );

        let mut guidance = stable;
        guidance.capability = Capability::Sink(SinkCapability {
            locator: SinkLocator::GlobalCall {
                name: "guidanceOnly".to_owned(),
            },
            class: RecipeClass::CodeInjection,
            severity: RecipeSeverity::High,
            argument: ArgumentShape::BuiltString(0),
            requires_packages: Vec::new(),
            ignore_source_kinds: Vec::new(),
        });
        guidance.maturity = Maturity::Guidance;
        guidance.evidence = Evidence::default();
        guidance.id = guidance.canonical_id();
        apply(&mut model, &guidance).unwrap();
        assert!(model.global_sink("guidanceOnly").is_none());

        let mut quarantined = stable_sink();
        quarantined.quarantined = true;
        apply(&mut model, &quarantined).unwrap();
        assert!(model.global_sink("recipeDanger").is_some());
    }

    #[test]
    fn every_capability_maps_to_a_bounded_existing_model_operation() {
        let mut model = Model::from_packs([(
            "fixture",
            "name: fixture\nsinks:\n  - {global: [guardedDanger], class: code-injection, severity: high, args: [\"any:0\"]}\n",
        )]);

        let source = stable(
            Capability::Source(SourceCapability::MemberRead {
                object: "publicContext".to_owned(),
                property: "input".to_owned(),
                source_kind: "http".to_owned(),
                fixed_start: false,
            }),
            vec![Predicate::ExactMemberRead],
        );
        apply(&mut model, &source).unwrap();
        assert!(model.member_sources.iter().any(|source| {
            source.object == "publicContext" && source.property == "input" && source.kind == "http"
        }));

        let propagator = stable(
            Capability::Propagator(PropagatorCapability::GlobalCall {
                name: "publicDecode".to_owned(),
                output: PropagatedValue::Scalar,
            }),
            vec![Predicate::ExactCall, Predicate::TaintedInput],
        );
        apply(&mut model, &propagator).unwrap();
        assert!(model.pass_globals.contains(&"publicDecode".to_owned()));

        let sanitizer = stable(
            Capability::Sanitizer(SanitizerCapability::GuardCall {
                name: "isPublicSafe".to_owned(),
            }),
            vec![Predicate::ExactCall, Predicate::TaintedInput],
        );
        apply(&mut model, &sanitizer).unwrap();
        assert!(model.validators.contains(&"isPublicSafe".to_owned()));

        let guard = stable(
            Capability::NegativeGuard(NegativeGuardCapability::IgnoreSourceKind {
                sink: SinkLocator::GlobalCall {
                    name: "guardedDanger".to_owned(),
                },
                source_kind: "cli".to_owned(),
            }),
            vec![Predicate::ExactCall, Predicate::DominatesSink],
        );
        apply(&mut model, &guard).unwrap();
        assert_eq!(
            model.global_sink("guardedDanger").unwrap().ignore_kinds,
            ["cli"]
        );
    }
}

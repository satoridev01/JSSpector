#!/usr/bin/env python3
"""Validate, evaluate and promote anonymous deterministic recipe capabilities.

This module is intentionally independent from the online controller. It consumes
private repository-labelled evidence, but emits only aggregate evaluation and public
recipe state. Exact repository identities never cross into a public recipe.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
from collections import Counter
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence


SCHEMA_VERSION = 2
MATURITIES = frozenset({"guidance", "candidate", "stable", "quarantined"})
KINDS = frozenset({"detection", "exploit", "fix"})
AB_CONFIGURATIONS = {
    "no-recipes": {"detection": False, "exploit": False, "fix": False},
    "exploit": {"detection": False, "exploit": True, "fix": False},
    "fix": {"detection": False, "exploit": False, "fix": True},
    "both": {"detection": False, "exploit": True, "fix": True},
    "detection": {"detection": True, "exploit": True, "fix": True},
}

EXPLOIT_OPERATORS = frozenset(
    {
        "use-native-route",
        "resolve-route-from-entry",
        "infer-required-siblings-from-schema",
        "infer-fixed-guard-values",
        "mint-session-from-discovered-auth-endpoints",
        "move-entry-to-query",
        "move-entry-to-body",
        "move-entry-to-path",
        "move-entry-to-header",
        "move-entry-to-url",
        "encode-as-json",
        "encode-as-form",
        "encode-as-base64",
        "encode-as-path-segment",
        "select-payload-family",
        "select-oracle-family",
        "mongodb-match-differential",
    }
)
EXPLOIT_OPERATOR_GROUPS = {
    "route": frozenset(
        {"use-native-route", "resolve-route-from-entry", "resolve-sibling-route", "resolve-guarded-route"}
    ),
    "method": frozenset(
        {"use-native-method", "use-get", "use-post", "use-put", "use-patch", "use-delete"}
    ),
    "entry": frozenset(
        {
            "use-native-entry",
            "move-entry-to-query",
            "move-entry-to-body",
            "move-entry-to-path",
            "move-entry-to-header",
            "move-entry-to-url",
        }
    ),
    "siblings": frozenset(
        {"use-native-siblings", "infer-required-siblings-from-schema", "infer-fixed-guard-values"}
    ),
    "encoding": frozenset(
        {"use-native-encoding", "encode-as-json", "encode-as-form", "encode-as-base64", "encode-as-path-segment"}
    ),
    "payload": frozenset(
        {"native", "command", "javascript", "file-traversal", "ssrf-marker", "nosql-differential"}
    ),
}
EXPLOIT_UNIT_OPERATORS = frozenset({"mint-session-from-discovered-auth-endpoints"})
FIX_OPERATORS = frozenset(
    {
        "replace-eval-with-existing-fallback",
        "parameterize-sequelize-query-template",
        "coerce-nosql-filter-leaf-to-string",
        "reject-query-object-for-scalar-contract",
        "constrain-path-to-canonical-root",
        "constrain-archive-entry-to-canonical-root",
        "use-path-basename-for-leaf-only-contract",
        "use-traced-path-basename-for-leaf-only-contract",
        "normalize-url-path-below-root",
        "replace-shell-template-with-exec-file",
        "escape-html-text-expression",
        "pin-ssrf-socket-lookup",
        "pin-node-request-socket-lookup",
        "pin-axios-socket-lookup",
        "anchor-ssrf-to-trusted-url-base",
        "bind-ssrf-to-existing-https-gateway",
        "enforce-exact-host-allowlist",
        "enable-cloudflare-strict-public-fetch",
    }
)
# Remediation strategies a guidance fix recipe may name, and when not to apply one. A strategy is
# shown to the model and never executed; the same closed lists as the scanner's `STRATEGIES` and
# `AVOID_WHEN`.
FIX_STRATEGIES = frozenset(
    {
        "code-evaluation",
        "process-argument-vector",
        "process-execution",
        "database-filter-sanitization",
        "database-scalar-contract",
        "leaf-path",
        "url-path-below-root",
        "file-path-below-root",
        "object-property-write",
        "sql-query",
        "platform-public-request",
        "object-storage-request",
        "finite-upstream-request",
        "public-network-request",
        "xml-entity-resolution",
        "contextual-output",
        "security-sink",
    }
)
FIX_AVOID_WHEN = frozenset(
    {
        "nested-paths-are-legitimate",
        "generic-public-url-contract",
        "fixed-upstream-contract",
        "no-platform-guarantee",
        "object-filters-are-legitimate",
        "identifier-from-request",
        "markup-is-the-contract",
        "executable-choice-is-legitimate",
    }
)
DETECTION_OPERATORS = frozenset(
    {
        "add-source",
        "add-sink",
        "add-propagator",
        "add-sanitizer",
        "add-negative-guard",
    }
)
EXPLOIT_PAYLOAD_FAMILIES = frozenset(
    {"native", "command", "javascript", "file-traversal", "ssrf-marker", "nosql-differential"}
)
EXPLOIT_ORACLE_FAMILIES = frozenset(
    {
        "native",
        "command-output",
        "computed-response",
        "service-callback",
        "file-effect",
        "sensitive-file",
        "response-canary",
        "ssrf-direct",
        "ssrf-dns",
        "ssrf-public",
        "ssrf-allowlist-bypass",
        "query-result-differential",
    }
)

# Public recipes are semantic data. These fields are identifying provenance or
# executable evidence and belong only in the private replay/evaluation store.
FORBIDDEN_KEYS = frozenset(
    {
        "repo",
        "repository",
        "commit",
        "revision",
        "file",
        "filepath",
        "file_path",
        "path",
        "route",
        "url",
        "payload",
        "canary",
        "credential",
        "credentials",
        "password",
        "token",
        "secret",
        "response",
        "poc",
        "command",
        "before",
        "after",
        "diff",
        "snippet",
    }
)
IDENTITY_PATTERNS = (
    ("URL", re.compile(r"\b(?:https?|git|ssh)://", re.IGNORECASE)),
    (
        "repository identity",
        re.compile(r"(?<![\w.-])[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:\.git)?\b"),
    ),
    (
        "absolute or source path",
        re.compile(
            r"(?:^|[\s'\"])(?:/|[A-Za-z]:\\|(?:src|server|routes|controllers|packages)/)[^\s'\"]+"
        ),
    ),
    (
        "route literal",
        re.compile(r"(?:^|[\s'\"])/(?:api|auth|admin|v[0-9]+)(?:/|\b)", re.IGNORECASE),
    ),
    (
        "source location",
        re.compile(r"\.(?:[cm]?[jt]sx?|json|toml|ya?ml):[0-9]+\b", re.IGNORECASE),
    ),
    ("email", re.compile(r"\b[^\s@]+@[^\s@]+\.[^\s@]+\b")),
    (
        "canary",
        re.compile(
            r"\b(?:CANARY\s+[A-Fa-f0-9]{8,}|jss-canary-[A-Za-z0-9_-]+|18ebf[A-Fa-f0-9]{6,})\b",
            re.IGNORECASE,
        ),
    ),
    (
        "credential material",
        re.compile(
            r"\b(?:Bearer\s+[A-Za-z0-9._~-]+|password\s*[:=]|api[_-]?key\s*[:=])",
            re.IGNORECASE,
        ),
    ),
    (
        "proof transcript",
        re.compile(
            r"\b(?:curl\s+-|HTTP/[12](?:\.[01])?\s+[1-5][0-9]{2}|uid=[0-9]+\b)",
            re.IGNORECASE,
        ),
    ),
)


def canonical_semantics(recipe: Mapping[str, Any]) -> dict[str, Any]:
    """Return the immutable semantic portion used for the content-derived identifier."""
    kind = recipe.get("kind")
    if kind == "exploit":
        applicability = dict(recipe.get("applicability") or {})
        for name in ("framework_traits", "runtime_traits"):
            values = applicability.get(name, [])
            applicability[name] = sorted(set(values)) if isinstance(values, list) else values
        operators = recipe.get("operators", [])
        normalized_operators = sorted(
            operators if isinstance(operators, list) else [],
            key=lambda value: json.dumps(value, sort_keys=True, separators=(",", ":")),
        )
        controls = recipe.get("controls", [])
        return {
            "schema_version": recipe.get("schema_version"),
            "kind": kind,
            "applicability": applicability,
            "operators": normalized_operators,
            "payload_family": recipe.get("payload_family"),
            "oracle_family": recipe.get("oracle_family"),
            "controls": sorted(set(controls)) if isinstance(controls, list) else controls,
        }
    fields = {
        "detection": ("schema_version", "kind", "capability", "predicates"),
        "fix": (
            "schema_version",
            "kind",
            "applicability",
            "operator",
            "strategy",
            "avoid_when",
            "preconditions",
            "proof",
        ),
    }.get(kind)
    if fields is None:
        mutable = {"id", "maturity", "statistics", "evaluation", "quarantined"}
        return {str(key): value for key, value in recipe.items() if key not in mutable}
    return {field: recipe[field] for field in fields if field in recipe}


def canonical_bytes(recipe: Mapping[str, Any]) -> bytes:
    return json.dumps(
        canonical_semantics(recipe),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("ascii")


def canonical_sha256(recipe: Mapping[str, Any]) -> str:
    return hashlib.sha256(canonical_bytes(recipe)).hexdigest()


def canonical_id(recipe: Mapping[str, Any]) -> str:
    return canonical_sha256(recipe)[:16]


def _walk(
    value: Any, path: tuple[str, ...] = ()
) -> Iterable[tuple[tuple[str, ...], Any]]:
    yield path, value
    if isinstance(value, Mapping):
        for key in sorted(value, key=str):
            yield from _walk(value[key], (*path, str(key)))
    elif isinstance(value, list):
        for index, child in enumerate(value):
            yield from _walk(child, (*path, str(index)))


def privacy_violations(recipe: Mapping[str, Any]) -> list[str]:
    violations: set[str] = set()
    for path, value in _walk(recipe):
        key = path[-1].casefold() if path else ""
        typed_operator_key = len(path) >= 3 and path[0] == "operators"
        if (
            key in FORBIDDEN_KEYS
            and not typed_operator_key
            and value not in (None, "", [], {})
        ):
            violations.add(f"forbidden public field: {'.'.join(path)}")
        if not isinstance(value, str) or key == "id":
            continue
        for label, pattern in IDENTITY_PATTERNS:
            if pattern.search(value):
                violations.add(f"{label} in public value: {'.'.join(path)}")
    return sorted(violations)


def _strings(value: Any) -> bool:
    return (
        isinstance(value, list)
        and bool(value)
        and all(
            isinstance(item, str) and bool(item) and len(item) <= 128 for item in value
        )
    )


def validate_recipe(recipe: Mapping[str, Any]) -> list[str]:
    errors = privacy_violations(recipe)
    if recipe.get("schema_version") != SCHEMA_VERSION:
        errors.append(f"schema_version must be {SCHEMA_VERSION}")
    kind = recipe.get("kind")
    if kind not in KINDS:
        errors.append("kind must be detection, exploit, or fix")
    accepted_maturities = (
        frozenset({"guidance", "candidate", "stable"})
        if kind == "detection"
        else MATURITIES
    )
    if recipe.get("maturity") not in accepted_maturities:
        errors.append("maturity is not valid for this recipe kind")
    allowed_fields = {
        "detection": {
            "schema_version", "id", "kind", "capability", "predicates", "maturity", "evidence", "quarantined"
        },
        "exploit": {
            "schema_version", "id", "kind", "applicability", "operators", "payload_family", "oracle_family", "controls", "maturity", "gates", "stats"
        },
        "fix": {
            "schema_version", "id", "kind", "class", "sink", "introduces", "note", "operator", "strategy", "avoid_when", "maturity", "gates", "stats", "applicability", "preconditions", "proof", "before", "after", "proven", "offered", "first_try"
        },
    }.get(str(kind), set())
    unknown_fields = sorted(set(recipe) - allowed_fields)
    if unknown_fields:
        errors.append("unknown public fields: " + ", ".join(unknown_fields))
    if kind == "detection":
        capability = recipe.get("capability")
        predicates = recipe.get("predicates")
        if not isinstance(capability, Mapping) or capability.get("type") not in {
            "source",
            "sink",
            "propagator",
            "sanitizer",
            "negative-guard",
        }:
            errors.append("detection recipes require a typed capability")
        if not isinstance(predicates, list) or not predicates or not all(
            isinstance(predicate, Mapping) and isinstance(predicate.get("type"), str)
            for predicate in predicates
        ):
            errors.append("detection recipes require typed structural predicates")
        detection_evidence = recipe.get("evidence", {})
        evidence_fields = {
            "peer_reviewed",
            "positive_fixtures",
            "negative_fixtures",
            "independent_shapes",
            "holdout_passes",
            "false_matches",
        }
        if not isinstance(detection_evidence, Mapping):
            errors.append("detection evidence must be an object")
        else:
            if set(detection_evidence) - evidence_fields:
                errors.append("detection evidence contains unknown counters")
            if not isinstance(detection_evidence.get("peer_reviewed", False), bool):
                errors.append("detection peer_reviewed must be boolean")
            if any(
                not isinstance(detection_evidence.get(field, 0), int)
                or isinstance(detection_evidence.get(field, 0), bool)
                or detection_evidence.get(field, 0) < 0
                for field in evidence_fields - {"peer_reviewed"}
            ):
                errors.append("detection evidence counters must be non-negative integers")
        supplied = recipe.get("id")
        expected = canonical_id(recipe)
        if supplied != expected:
            errors.append(f"id is not canonical; expected {expected}")
        return sorted(set(errors))
    applicability = recipe.get("applicability")
    if not isinstance(applicability, Mapping) or not applicability:
        errors.append("applicability must be a non-empty object")
    else:
        required = {"class", "sink_family"}
        if kind == "exploit":
            required.add("source_kind")
        if not required.issubset(applicability):
            errors.append(
                "applicability requires " + ", ".join(sorted(required))
            )
        for name, value in applicability.items():
            if name in {"framework_traits", "runtime_traits"}:
                if not isinstance(value, list) or not all(
                    isinstance(item, str) and item for item in value
                ):
                    errors.append(f"applicability {name} must be semantic strings")
            elif value is not None and (not isinstance(value, str) or not value):
                errors.append(f"applicability {name} must be a semantic string")
    operators: list[str] = []
    allowlist: frozenset[str] = frozenset()
    if kind == "fix":
        if isinstance(recipe.get("operator"), str) and "strategy" in recipe:
            errors.append("a fix recipe names an operator or a strategy, not both")
        if isinstance(recipe.get("operator"), str):
            operators = [str(recipe["operator"])]
            allowlist = FIX_OPERATORS
        elif isinstance(recipe.get("strategy"), str):
            # Guidance the model is shown, never code: it names a closed strategy instead.
            operators = [str(recipe["strategy"])]
            allowlist = FIX_STRATEGIES
            avoid_when = recipe.get("avoid_when", [])
            if not isinstance(avoid_when, list) or any(
                condition not in FIX_AVOID_WHEN for condition in avoid_when
            ):
                errors.append("fix strategy avoid_when must use the closed condition list")
            if recipe.get("before") or recipe.get("after"):
                errors.append("a fix strategy carries no source snippets")
        else:
            allowlist = FIX_OPERATORS
        if not _strings(recipe.get("preconditions")):
            errors.append("fix recipes require typed preconditions")
        note = recipe.get("note")
        if note is not None and (not isinstance(note, str) or len(note) > 800):
            errors.append("fix recipe note must be at most 800 characters")
        sink = recipe.get("sink", "")
        if not isinstance(sink, str) or len(sink) > 256:
            errors.append("fix recipe sink must be at most 256 characters")
        introduces = recipe.get("introduces", [])
        if (
            not isinstance(introduces, list)
            or len(introduces) > 8
            or any(not isinstance(value, str) or len(value) > 128 for value in introduces)
        ):
            errors.append("fix recipe introduces must contain at most eight bounded strings")
        for field in ("preconditions", "proof"):
            values = recipe.get(field)
            if isinstance(values, list) and (
                len(values) > 16
                or any(not isinstance(value, str) or len(value) > 128 for value in values)
            ):
                errors.append(f"fix recipe {field} must contain at most 16 bounded strings")
    elif kind == "exploit":
        raw_operators = recipe.get("operators")
        categories: set[str] = set()
        if not isinstance(raw_operators, list):
            errors.append("exploit operators must be a list")
        else:
            for operator in raw_operators:
                if isinstance(operator, str):
                    if operator not in EXPLOIT_UNIT_OPERATORS:
                        errors.append(f"exploit operator is not allowlisted: {operator}")
                    category = "auth"
                elif isinstance(operator, Mapping) and len(operator) == 1:
                    category, value = next(iter(operator.items()))
                    if (
                        category not in EXPLOIT_OPERATOR_GROUPS
                        or value not in EXPLOIT_OPERATOR_GROUPS.get(category, frozenset())
                    ):
                        errors.append(
                            f"exploit operator is not allowlisted: {category}={value}"
                        )
                else:
                    errors.append("exploit operators must be closed typed values")
                    continue
                if category in categories:
                    errors.append(f"duplicate exploit operator category: {category}")
                categories.add(category)
        if not raw_operators and not recipe.get("payload_family") and not recipe.get("oracle_family"):
            errors.append("recipe requires an operator, payload family, or oracle family")
        operators = ["typed"] if raw_operators or recipe.get("payload_family") or recipe.get("oracle_family") else []
        allowlist = frozenset({"typed"})
        payload = recipe.get("payload_family")
        if payload is not None and payload not in EXPLOIT_PAYLOAD_FAMILIES:
            errors.append(f"payload family is not allowlisted: {payload}")
        oracle = recipe.get("oracle_family")
        if oracle is not None and oracle not in EXPLOIT_ORACLE_FAMILIES:
            errors.append(f"oracle family is not allowlisted: {oracle}")
    if not operators:
        errors.append("recipe requires at least one allowlisted operator")
    unknown = sorted(set(operators) - allowlist)
    if unknown:
        errors.append(f"operators are not allowlisted: {', '.join(unknown)}")
    proof = recipe.get("proof", recipe.get("controls"))
    if not _strings(proof):
        errors.append("recipe requires non-empty proof gates or controls")
    if kind == "exploit" and isinstance(proof, list):
        if "planned-sink-marker" not in proof or len(set(proof)) < 2:
            errors.append("exploit controls require the sink marker and a negative control")
    gates = recipe.get("gates", {})
    gate_fields = {
        "peer_reviewed",
        "positive_fixtures",
        "negative_fixtures",
        "holdout_passed",
    }
    if not isinstance(gates, Mapping) or set(gates) - gate_fields:
        errors.append("promotion gates must be a closed object")
    elif (
        not isinstance(gates.get("peer_reviewed", False), bool)
        or not isinstance(gates.get("holdout_passed", False), bool)
        or any(
            not isinstance(gates.get(field, 0), int)
            or isinstance(gates.get(field, 0), bool)
            or gates.get(field, 0) < 0
            for field in ("positive_fixtures", "negative_fixtures")
        )
    ):
        errors.append("promotion gates have invalid types")
    stats = recipe.get("stats", {})
    stats_fields = {
        "matched",
        "attempted",
        "timed_out",
        "duration_ms",
        "independent_shapes",
        "regressions",
    } | (
        {"sink_reached", "oracle_verified", "accelerated"}
        if kind == "exploit"
        else {"materialized", "fix_proven"}
    )
    if not isinstance(stats, Mapping) or set(stats) - stats_fields:
        errors.append("outcome stats must be a closed object")
    elif any(
        not isinstance(stats.get(field, 0), int)
        or isinstance(stats.get(field, 0), bool)
        or stats.get(field, 0) < 0
        for field in stats_fields
    ):
        errors.append("outcome stats must be non-negative integers")
    elif kind == "exploit" and not (
        stats.get("oracle_verified", 0) <= stats.get("sink_reached", 0)
        <= stats.get("attempted", 0)
        and stats.get("accelerated", 0) <= stats.get("oracle_verified", 0)
        and stats.get("timed_out", 0) <= stats.get("attempted", 0)
    ):
        errors.append("exploit outcome counters are inconsistent")
    elif kind == "fix" and not (
        (
            stats.get("fix_proven", 0) <= stats.get("attempted", 0)
            if "strategy" in recipe
            else stats.get("fix_proven", 0) <= stats.get("materialized", 0)
        )
        and stats.get("materialized", 0) <= stats.get("attempted", 0)
        and stats.get("timed_out", 0) <= stats.get("attempted", 0)
    ):
        errors.append("fix outcome counters are inconsistent")
    supplied = recipe.get("id")
    expected = canonical_id(recipe)
    if supplied != expected:
        errors.append(f"id is not canonical; expected {expected}")
    return sorted(set(errors))


def repository_partition(repository: str, *, seed: str, holdout_percent: int) -> str:
    if not 1 <= holdout_percent <= 99:
        raise ValueError("holdout_percent must be between 1 and 99")
    digest = hashlib.sha256(f"{seed}\0{repository.casefold()}".encode()).digest()
    return (
        "holdout"
        if int.from_bytes(digest[:8], "big") % 100 < holdout_percent
        else "train"
    )


def partition_cases(
    cases: Sequence[Mapping[str, Any]], *, seed: str, holdout_percent: int
) -> list[dict[str, Any]]:
    repositories: dict[str, str] = {}
    output: list[dict[str, Any]] = []
    for original in cases:
        repository = original.get("repository")
        if not isinstance(repository, str) or not repository:
            raise ValueError("every case requires repository")
        split = repositories.setdefault(
            repository.casefold(),
            repository_partition(
                repository, seed=seed, holdout_percent=holdout_percent
            ),
        )
        case = dict(original)
        case["partition"] = split
        outcome = str(case.get("expected_outcome", "unknown")).casefold()
        case["label"] = (
            "positive"
            if outcome == "verified"
            else (
                "negative"
                if outcome in {"false_positive", "not-reproduced", "rejected"}
                else "unknown"
            )
        )
        output.append(case)
    return sorted(
        output,
        key=lambda case: (
            str(case["repository"]).casefold(),
            str(case.get("revision", "")),
            str(case.get("finding_id", case.get("fingerprint", ""))),
        ),
    )


def ab_schedule(repositories: Iterable[str], *, seed: str) -> list[dict[str, Any]]:
    names = list(AB_CONFIGURATIONS)
    scheduled: list[dict[str, Any]] = []
    for repository in sorted(set(repositories), key=str.casefold):
        digest = hashlib.sha256(f"{seed}\0{repository.casefold()}".encode()).digest()
        offset = int.from_bytes(digest[:4], "big") % len(names)
        order = names[offset:] + names[:offset]
        if digest[4] & 1:
            order.reverse()
        scheduled.append(
            {
                "repository": repository,
                "order": order,
                "configurations": {name: AB_CONFIGURATIONS[name] for name in order},
            }
        )
    return scheduled


def _positive_pass(kind: str, event: Mapping[str, Any]) -> bool:
    if kind == "exploit":
        return bool(event.get("sink_reached") and event.get("oracle_verified"))
    if kind == "fix":
        return bool(event.get("fix_proven") and event.get("benign_preserved"))
    return bool(event.get("detected") and event.get("flow_proven"))


def _regression(event: Mapping[str, Any]) -> bool:
    return any(
        event.get(key) is True
        for key in (
            "regression",
            "false_positive_published",
            "incorrect_fix",
            "benign_regression",
        )
    ) or str(event.get("outcome", "")).casefold() in {"regression", "unsafe"}


def collapse_evidence(
    evidence: Sequence[Mapping[str, Any]],
) -> list[dict[str, Any]]:
    """Join the individual progress events belonging to one causal proof.

    The verifier deliberately emits match, attempt, sink/oracle and fix events separately.  A
    promotion decision, however, must require those gates on the same finding/run rather than
    accidentally combining unrelated observations.  Runtime events always carry a finding
    fingerprint; already-collapsed fixtures without a correlation key remain separate.
    """

    aliases = {
        "match": "matched",
        "matched": "matched",
        "attempt": "attempted",
        "attempted": "attempted",
        "sink_reached": "sink_reached",
        "oracle_verified": "oracle_verified",
        "fix_materialized": "fix_materialized",
        "fix_proven": "fix_proven",
        "proof_rejected": "proof_rejected",
        "timeout": "timed_out",
        "timed_out": "timed_out",
        "incorrect_fix": "incorrect_fix",
        "benign_regression": "benign_regression",
        "peer_rejected": "peer_rejected",
        "guided_offered": "guided_offered",
        "guided_fix_proven": "guided_fix_proven",
    }
    correlation_fields = ("run_id", "case_id", "finding_id", "fingerprint")
    boolean_fields = {
        "matched",
        "attempted",
        "sink_reached",
        "oracle_verified",
        "fix_materialized",
        "fix_proven",
        "benign_preserved",
        "proof_rejected",
        "timed_out",
        "accelerated",
        "detected",
        "flow_proven",
        "regression",
        "false_positive_published",
        "incorrect_fix",
        "benign_regression",
        "published",
        "peer_rejected",
        "guided_offered",
        "guided_fix_proven",
    }
    grouped: dict[tuple[Any, ...], dict[str, Any]] = {}
    uncorrelated: list[dict[str, Any]] = []

    for source in evidence:
        if not isinstance(source, Mapping):
            continue
        event = dict(source)
        emitted = event.get("recipe_event")
        flag = aliases.get(str(emitted))
        if flag is not None:
            event[flag] = True
        # `fix_proven` is emitted only after JSSpector's complete proof sandwich, which includes
        # preserving the benign control.  Preserve that causal guarantee in raw progress evidence.
        if event.get("recipe_kind") == "fix" and event.get("fix_proven") is True:
            event["benign_preserved"] = True

        correlation = next(
            (
                (field, event.get(field))
                for field in correlation_fields
                if isinstance(event.get(field), str) and event.get(field)
            ),
            None,
        )
        if correlation is None:
            uncorrelated.append(event)
            continue
        key = (
            event.get("recipe_id"),
            event.get("repository"),
            event.get("partition"),
            event.get("label"),
            correlation,
            # The model's own baseline is reported in every arm; only the arm that offers no
            # recipe is the A/B's control, so its arms are kept apart.
            event.get("configuration") if event.get("recipe_id") == GUIDED_BASELINE else None,
        )
        target = grouped.setdefault(key, event)
        if target is not event:
            for field, value in event.items():
                if field in boolean_fields:
                    target[field] = target.get(field) is True or value is True
                elif field == "duration_ms" and isinstance(value, (int, float)):
                    previous = target.get(field, 0)
                    target[field] = max(
                        previous if isinstance(previous, (int, float)) else 0, value
                    )
                elif field not in target or target[field] in (None, ""):
                    target[field] = value
            if _regression(event):
                target["regression"] = True
                target["outcome"] = "regression"

    return [*grouped.values(), *uncorrelated]


def peer_review_errors(review: Mapping[str, Any] | None, recipe_sha: str) -> list[str]:
    if not isinstance(review, Mapping):
        return ["peer review is missing"]
    errors: list[str] = []
    if review.get("schema_version") != 1:
        errors.append("peer review schema_version must be 1")
    if review.get("policy") != "jsspector-recipe-governance":
        errors.append("peer review policy is not recipe governance")
    if review.get("approved") is not True:
        errors.append("peer review did not approve promotion")
    if review.get("recipe_sha256") != recipe_sha:
        errors.append("peer review is not bound to canonical recipe bytes")
    reviewer = review.get("reviewer")
    if not isinstance(reviewer, Mapping):
        errors.append("peer review reviewer is missing")
    elif not (
        isinstance(reviewer.get("model"), str)
        and reviewer.get("model")
        and isinstance(reviewer.get("reasoning_effort"), str)
        and reviewer.get("reasoning_effort")
        and isinstance(reviewer.get("duration_ms"), int)
        and not isinstance(reviewer.get("duration_ms"), bool)
        and reviewer["duration_ms"] >= 0
    ):
        errors.append("peer review reviewer metadata is invalid")
    checks = review.get("checks")
    required = {"privacy", "abstraction", "applicability", "proof_gates"}
    if not isinstance(checks, Mapping) or any(
        checks.get(key) is not True for key in required
    ):
        errors.append("peer review did not pass every governance check")
    return errors


# The recipe id under which the scanner reports the model's fix search itself, in every arm. In the
# arm that offers no recipe it is the control a strategy recipe's A/B compares against.
GUIDED_BASELINE = "__fix_baseline__"
GUIDED_CONTROL_CONFIGURATION = "no-recipes"


def strategy_lift(
    relevant: Sequence[Mapping[str, Any]],
    collapsed: Sequence[Mapping[str, Any]],
    partition: str,
) -> tuple[int, int]:
    """(fixes proven with the strategy offered minus fixes proven by the model alone, findings
    compared) on `partition`: only findings both arms reached count."""

    def key(event: Mapping[str, Any]) -> str | None:
        value = event.get("finding_id") or event.get("fingerprint")
        return str(value) if value else None

    control: dict[str, bool] = {}
    for event in collapsed:
        if (
            event.get("recipe_id") == GUIDED_BASELINE
            and event.get("configuration") == GUIDED_CONTROL_CONFIGURATION
            and (name := key(event))
        ):
            control[name] = control.get(name, False) or event.get("guided_fix_proven") is True
    treated: dict[str, bool] = {}
    for event in relevant:
        if (
            event.get("partition") == partition
            and (event.get("guided_offered") or event.get("guided_fix_proven"))
            and (name := key(event))
            and name in control
        ):
            treated[name] = treated.get(name, False) or event.get("guided_fix_proven") is True
    lift = sum(treated.values()) - sum(control[name] for name in treated)
    return lift, len(treated)


# Fixes the model wrote while a guidance recipe was offered, that an independent reviewer then
# rejected, on this many distinct repositories: the recipe leads the model astray, and is
# quarantined like a regression.
PEER_REJECTIONS_TO_QUARANTINE = 2


def _quarantined(recipe: Mapping[str, Any]) -> bool:
    return recipe.get("quarantined") is True or recipe.get("maturity") == "quarantined"


def evaluate_promotion(
    recipe: Mapping[str, Any],
    evidence: Sequence[Mapping[str, Any]],
    peer_review: Mapping[str, Any] | None,
    *,
    origins: Sequence[str] = (),
) -> dict[str, Any]:
    """The maturity `recipe` earns from `evidence`. `origins` are the repositories the recipe was
    learned on: they still count against it, but never towards it, since a recipe trivially
    reproduces the fix it was derived from. A quarantine is kept until it is lifted explicitly
    (`quarantine_release` on the recipe); new passing evidence alone never lifts it."""
    errors = validate_recipe(recipe)
    recipe_sha = canonical_sha256(recipe)
    review_errors = peer_review_errors(peer_review, recipe_sha)
    kind = str(recipe.get("kind", ""))
    collapsed = collapse_evidence(evidence)
    relevant = [
        event for event in collapsed if event.get("recipe_id") == recipe.get("id")
    ]
    fixture_implementations = {
        fixture.get("implementation_sha256")
        for event in relevant
        if isinstance((fixture := event.get("fixture")), Mapping)
        and isinstance(fixture.get("implementation_sha256"), str)
    }
    if fixture_implementations and (
        len(fixture_implementations) != 1
        or not isinstance(peer_review, Mapping)
        or peer_review.get("implementation_sha256") not in fixture_implementations
    ):
        review_errors.append(
            "peer review is not bound to the compiled implementation used by negative fixtures"
        )
    review_bound = not review_errors
    regressions = [event for event in relevant if _regression(event)]
    positive = [event for event in relevant if event.get("label") == "positive"]
    negative = [event for event in relevant if event.get("label") == "negative"]
    origin_set = {str(origin).casefold() for origin in origins}
    strategy = kind == "fix" and isinstance(recipe.get("strategy"), str)
    positive_passes = [
        event
        for event in positive
        if (event.get("guided_fix_proven") is True if strategy else _positive_pass(kind, event))
        and str(event.get("repository") or "").casefold() not in origin_set
    ]
    peer_rejected_repositories = {
        str(event.get("repository"))
        for event in relevant
        if event.get("peer_rejected") is True and event.get("repository")
    }
    negative_tested = [
        event
        for event in negative
        if any(
            event.get(key) is True for key in ("matched", "attempted", "proof_rejected")
        )
        or str(event.get("outcome", "")).casefold()
        in {"no-match", "rejected", "blocked", "verified", "proven"}
        or _positive_pass(kind, event)
    ]
    negative_failures = [
        event
        for event in negative_tested
        if _positive_pass(kind, event) or event.get("published") is True
    ]
    negative_passes = [
        event for event in negative_tested if event not in negative_failures
    ]
    repositories = {
        str(event.get("repository"))
        for event in positive_passes
        if event.get("repository")
    }
    shapes = {
        str(event.get("shape")) for event in positive_passes if event.get("shape")
    }
    train_passes = [
        event for event in positive_passes if event.get("partition") == "train"
    ]
    holdout_passes = [
        event for event in positive_passes if event.get("partition") == "holdout"
    ]

    reasons: list[str] = []
    if errors:
        maturity = "quarantined"
        reasons.append("schema_or_privacy_validation_failed")
    elif regressions or negative_failures:
        maturity = "quarantined"
        reasons.append("regression_or_negative_case_succeeded")
    elif len(peer_rejected_repositories) >= PEER_REJECTIONS_TO_QUARANTINE:
        maturity = "quarantined"
        reasons.append("repeated_peer_rejections")
    elif _quarantined(recipe) and not recipe.get("quarantine_release"):
        maturity = "quarantined"
        reasons.append("quarantine_is_sticky")
    elif strategy:
        # Guidance the model is shown earns its maturity by an A/B against the model alone on the
        # same findings, not by negative fixtures, which a model fix never runs on.
        train_lift, train_compared = strategy_lift(relevant, collapsed, "train")
        holdout_lift, holdout_compared = strategy_lift(relevant, collapsed, "holdout")
        if (
            review_bound
            and train_passes
            and holdout_passes
            and holdout_compared
            and holdout_lift > 0
            and len(repositories) >= 2
        ):
            maturity = "stable"
        elif (
            review_bound
            and train_passes
            and train_compared
            and train_lift >= 0
            and (not holdout_compared or holdout_lift >= 0)
        ):
            maturity = "candidate"
            reasons.append("needs_holdout_lift")
        else:
            maturity = "guidance"
            if not review_bound:
                reasons.append("peer_review_missing_or_not_bound")
            if not train_passes:
                reasons.append("no_positive_train_proof")
            if not train_compared:
                reasons.append("no_ab_control")
            elif train_lift < 0 or (holdout_compared and holdout_lift < 0):
                reasons.append("worse_than_the_model_alone")
    elif (
        review_bound
        and train_passes
        and holdout_passes
        and negative_passes
        and len(repositories) >= 2
        and len(shapes) >= 2
    ):
        maturity = "stable"
    elif review_bound and train_passes and negative_passes:
        maturity = "candidate"
        reasons.append("needs_independent_repository_shape_holdout")
    else:
        maturity = "guidance"
        if not review_bound:
            reasons.append("peer_review_missing_or_not_bound")
        if not train_passes:
            reasons.append("no_positive_train_proof")
        if not negative_passes:
            reasons.append("no_negative_fixture_pass")

    quarantined = maturity == "quarantined"
    runtime_maturity = "guidance" if kind == "detection" and quarantined else maturity
    return {
        "schema_version": SCHEMA_VERSION,
        "recipe_id": recipe.get("id"),
        "recipe_sha256": recipe_sha,
        "valid": not errors,
        "validation_errors": errors,
        "maturity": runtime_maturity,
        "quarantined": quarantined,
        "reasons": sorted(set(reasons)),
        "peer_review_bound": review_bound,
        "peer_review_errors": review_errors,
        "evidence": {
            "events": len(relevant),
            "positive_passes": len(positive_passes),
            "negative_passes": len(negative_passes),
            "negative_tested": len(negative_tested),
            "negative_failures": len(negative_failures),
            "regressions": len(regressions),
            "independent_repositories": len(repositories),
            "independent_shapes": len(shapes),
            "train_positive_passes": len(train_passes),
            "holdout_positive_passes": len(holdout_passes),
            "peer_rejected_repositories": len(peer_rejected_repositories),
        },
    }


def aggregate_evidence(evidence: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    by_recipe: dict[str, Counter[str]] = {}
    durations: dict[str, list[float]] = {}
    for event in evidence:
        recipe = event.get("recipe_id")
        if not isinstance(recipe, str):
            continue
        counters = by_recipe.setdefault(recipe, Counter())
        emitted = event.get("recipe_event")
        aliases = {
            "match": "matched",
            "matched": "matched",
            "attempt": "attempted",
            "attempted": "attempted",
            "sink_reached": "sink_reached",
            "oracle_verified": "oracle_verified",
            "fix_materialized": "fix_materialized",
            "fix_proven": "fix_proven",
            "proof_rejected": "proof_rejected",
            "timed_out": "timed_out",
        }
        if isinstance(emitted, str) and emitted in aliases:
            counters[aliases[emitted]] += 1
        for key in (
            "matched",
            "attempted",
            "sink_reached",
            "oracle_verified",
            "fix_materialized",
            "fix_proven",
            "proof_rejected",
            "timed_out",
        ):
            if event.get(key) is True and aliases.get(str(emitted)) != key:
                counters[key] += 1
        duration = event.get("duration_ms")
        if isinstance(duration, (int, float)) and not isinstance(duration, bool):
            durations.setdefault(recipe, []).append(float(duration))
    return {
        recipe: {
            **dict(sorted(counters.items())),
            "duration_ms": {
                "count": len(durations.get(recipe, [])),
                "total": round(sum(durations.get(recipe, [])), 3),
            },
        }
        for recipe, counters in sorted(by_recipe.items())
    }


def promoted_recipe(
    recipe: Mapping[str, Any],
    evidence: Sequence[Mapping[str, Any]],
    evaluation: Mapping[str, Any],
) -> dict[str, Any]:
    """Apply an evaluation to public, aggregate-only runtime state.

    The semantic fields and content-derived ID are deliberately left untouched.  Exact repository
    names, shapes and transcripts are consumed to calculate counts but are never copied into the
    returned public recipe.
    """

    promoted = json.loads(json.dumps(recipe))
    kind = str(promoted.get("kind", ""))
    recipe_id = promoted.get("id")
    relevant = [event for event in evidence if event.get("recipe_id") == recipe_id]
    summary = evaluation.get("evidence")
    summary = summary if isinstance(summary, Mapping) else {}
    maturity = str(evaluation.get("maturity", "guidance"))
    quarantined = bool(evaluation.get("quarantined"))

    def count(field: str, *event_names: str) -> int:
        return sum(
            1
            for event in relevant
            if event.get(field) is True
            or event.get("recipe_event") in event_names
        )

    if kind == "detection":
        prior = promoted.get("evidence")
        prior = prior if isinstance(prior, Mapping) else {}
        promoted["maturity"] = "guidance" if quarantined else maturity
        promoted["quarantined"] = quarantined
        promoted["evidence"] = {
            "peer_reviewed": bool(evaluation.get("peer_review_bound")),
            "positive_fixtures": max(
                int(prior.get("positive_fixtures", 0)),
                int(summary.get("train_positive_passes", 0)),
            ),
            "negative_fixtures": max(
                int(prior.get("negative_fixtures", 0)),
                int(summary.get("negative_passes", 0)),
            ),
            "independent_shapes": max(
                int(prior.get("independent_shapes", 0)),
                int(summary.get("independent_shapes", 0)),
            ),
            "holdout_passes": max(
                int(prior.get("holdout_passes", 0)),
                int(summary.get("holdout_positive_passes", 0)),
            ),
            "false_matches": max(
                int(prior.get("false_matches", 0)),
                int(summary.get("regressions", 0))
                + int(summary.get("negative_failures", 0)),
            ),
        }
        return promoted

    promoted["maturity"] = "quarantined" if quarantined else maturity
    prior_gates = promoted.get("gates")
    prior_gates = prior_gates if isinstance(prior_gates, Mapping) else {}
    promoted["gates"] = {
        "peer_reviewed": bool(evaluation.get("peer_review_bound")),
        "positive_fixtures": max(
            int(prior_gates.get("positive_fixtures", 0)),
            int(summary.get("train_positive_passes", 0)),
        ),
        "negative_fixtures": max(
            int(prior_gates.get("negative_fixtures", 0)),
            int(summary.get("negative_passes", 0)),
        ),
        "holdout_passed": bool(summary.get("holdout_positive_passes", 0)),
    }
    prior_stats = promoted.get("stats")
    prior_stats = prior_stats if isinstance(prior_stats, Mapping) else {}
    common = {
        "matched": max(
            int(prior_stats.get("matched", 0)), count("matched", "match", "matched")
        ),
        "attempted": max(
            int(prior_stats.get("attempted", 0)),
            count("attempted", "attempt", "attempted"),
        ),
        "timed_out": max(
            int(prior_stats.get("timed_out", 0)), count("timed_out", "timed_out")
        ),
        "duration_ms": max(
            int(prior_stats.get("duration_ms", 0)),
            sum(
                int(event.get("duration_ms", 0))
                for event in relevant
                if isinstance(event.get("duration_ms"), (int, float))
                and not isinstance(event.get("duration_ms"), bool)
            ),
        ),
        "independent_shapes": max(
            int(prior_stats.get("independent_shapes", 0)),
            int(summary.get("independent_shapes", 0)),
        ),
        "regressions": max(
            int(prior_stats.get("regressions", 0)),
            int(summary.get("regressions", 0))
            + int(summary.get("negative_failures", 0)),
        ),
    }
    common["attempted"] = max(common["attempted"], common["timed_out"])
    if kind == "exploit":
        sink_reached = count("sink_reached", "sink_reached")
        oracle_verified = count("oracle_verified", "oracle_verified")
        oracle_verified = max(
            int(prior_stats.get("oracle_verified", 0)), oracle_verified
        )
        sink_reached = max(
            int(prior_stats.get("sink_reached", 0)), sink_reached, oracle_verified
        )
        common["attempted"] = max(common["attempted"], sink_reached)
        promoted["stats"] = {
            **common,
            "sink_reached": sink_reached,
            "oracle_verified": oracle_verified,
            "accelerated": min(
                oracle_verified,
                max(
                    int(prior_stats.get("accelerated", 0)),
                    count("accelerated", "accelerated"),
                ),
            ),
        }
    elif kind == "fix":
        materialized = max(
            int(prior_stats.get("materialized", 0)),
            count("fix_materialized", "fix_materialized"),
        )
        fix_proven = max(
            int(prior_stats.get("fix_proven", 0)), count("fix_proven", "fix_proven")
        )
        materialized = max(materialized, fix_proven)
        common["attempted"] = max(common["attempted"], materialized)
        promoted["stats"] = {
            **common,
            "materialized": materialized,
            "fix_proven": fix_proven,
        }
    return promoted


def _read(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def _write(path: Path | None, value: Any) -> None:
    text = json.dumps(value, indent=2, sort_keys=True) + "\n"
    if path is None:
        print(text, end="")
    else:
        path.parent.mkdir(parents=True, exist_ok=True)
        temporary = path.with_suffix(path.suffix + ".tmp")
        temporary.write_text(text, encoding="utf-8")
        temporary.replace(path)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    validate = sub.add_parser("validate")
    validate.add_argument("recipe", type=Path)
    validate.add_argument("--output", type=Path)
    partition = sub.add_parser("partition")
    partition.add_argument("manifest", type=Path)
    partition.add_argument("--seed", default="jsspector-recipe-v2")
    partition.add_argument("--holdout-percent", type=int, default=25)
    partition.add_argument("--output", type=Path)
    configs = sub.add_parser("ab-configs")
    configs.add_argument("manifest", type=Path)
    configs.add_argument("--seed", default="jsspector-recipe-v2")
    configs.add_argument("--output", type=Path)
    promote = sub.add_parser("evaluate")
    promote.add_argument("recipe", type=Path)
    promote.add_argument("evidence", type=Path)
    promote.add_argument("--peer-review", type=Path)
    promote.add_argument("--output", type=Path)
    promote.add_argument(
        "--promoted-recipe",
        type=Path,
        help="atomically write the aggregate-only recipe state selected by this evaluation",
    )
    args = parser.parse_args()

    if args.command == "validate":
        recipe = _read(args.recipe)
        errors = validate_recipe(recipe)
        _write(
            args.output,
            {
                "canonical_sha256": canonical_sha256(recipe),
                "errors": errors,
                "valid": not errors,
            },
        )
        return 0 if not errors else 2
    if args.command == "partition":
        manifest = _read(args.manifest)
        cases = partition_cases(
            manifest.get("cases", []),
            seed=args.seed,
            holdout_percent=args.holdout_percent,
        )
        output = {
            "schema_version": SCHEMA_VERSION,
            "partition_seed": args.seed,
            "holdout_percent": args.holdout_percent,
            "cases": cases,
        }
        _write(args.output, output)
        return 0
    if args.command == "ab-configs":
        manifest = _read(args.manifest)
        repositories = [case["repository"] for case in manifest.get("cases", [])]
        _write(
            args.output,
            {
                "schema_version": SCHEMA_VERSION,
                "seed": args.seed,
                "schedule": ab_schedule(repositories, seed=args.seed),
            },
        )
        return 0
    recipe = _read(args.recipe)
    evidence_value = _read(args.evidence)
    evidence = (
        evidence_value.get("events", evidence_value)
        if isinstance(evidence_value, Mapping)
        else evidence_value
    )
    review = _read(args.peer_review) if args.peer_review else None
    result = evaluate_promotion(recipe, evidence, review)
    result["attribution"] = aggregate_evidence(evidence)
    if args.promoted_recipe is not None:
        public = promoted_recipe(recipe, evidence, result)
        promotion_errors = validate_recipe(public)
        result["promoted_recipe_valid"] = not promotion_errors
        result["promoted_recipe_errors"] = promotion_errors
        if not promotion_errors:
            _write(args.promoted_recipe, public)
    _write(args.output, result)
    return 0 if (
        result["valid"]
        and result["maturity"] != "quarantined"
        and not result.get("promoted_recipe_errors")
    ) else 2


if __name__ == "__main__":
    raise SystemExit(main())

"""Audit recorded, synthetic tenant authorization decisions, never real requests."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import sys

LABEL = re.compile(r"lab-[a-z][a-z0-9-]{0,39}")
VERSION = re.compile(r"policy-v[1-9][0-9]{0,5}")
HEX = re.compile(r"[0-9a-f]{64}")
ACTIONS = ("summary_view", "record_review", "record_approve")
LIMIT = 1_000_000

ADVICE = {
    "tenant_context_mismatch": "Review tenant context binding and ensure the ownership check precedes role evaluation.",
    "no_scoped_roles": "Verify the actor-to-tenant assignment history. If access is justified, grant the narrowest tenant-scoped role.",
    "role_does_not_permit_action": "Review the approved role matrix. Prefer a narrow entitlement rather than broadening the role globally.",
    "scoped_role_permits": "Review missing grants, inconsistent version selection, and enforcement logs before changing access.",
}


def ensure(condition, message):
    if not condition:
        raise ValueError(message)


def exact(value, fields, where):
    ensure(isinstance(value, dict) and set(value) == set(fields.split()),
           f"{where}: expected fields {fields}")


def label(value, where):
    ensure(isinstance(value, str) and LABEL.fullmatch(value),
           f"{where}: a fictional lab- identifier is required")
    return value


def unique(pairs):
    result = {}
    for key, value in pairs:
        ensure(key not in result, f"duplicate property: {key}")
        result[key] = value
    return result


def small_object(value, name, minimum=1):
    ensure(isinstance(value, dict) and minimum <= len(value) <= 500,
           f"{name}: unexpected shape or entry count")
    return value


def role_matrix(version, roles, known):
    for role, permissions in small_object(roles, version).items():
        label(role, "role")
        ensure(isinstance(permissions, list) and all(x in ACTIONS for x in permissions),
               f"{version}: role action must be on the synthetic allowlist")
        ensure(len(set(permissions)) == len(permissions), f"{version}: duplicate role permission")
        known.add(role)


def normalize(document):
    exact(document, "schema ownership assignments policies records", "evidence")
    ensure(type(document["schema"]) is int and document["schema"] == 1, "unsupported schema")
    owners = small_object(document["ownership"], "ownership")
    for resource, tenant in owners.items():
        label(resource, "resource")
        label(tenant, "owner tenant")
    tenants = set(owners.values())
    policies = small_object(document["policies"], "policies")
    known_roles = set()
    for version, roles in policies.items():
        ensure(VERSION.fullmatch(version), "policy version must look like policy-v1")
        role_matrix(version, roles, known_roles)
    assignments = document["assignments"]
    ensure(isinstance(assignments, list) and len(assignments) <= 2000, "invalid assignment count")
    scoped = {}
    for row in assignments:
        exact(row, "actor tenant roles", "assignment")
        actor, tenant = (label(row[k], k) for k in ("actor", "tenant"))
        ensure(tenant in tenants, "assignment tenant is absent from the evidence snapshot")
        roles = row["roles"]
        ensure(isinstance(roles, list) and roles and all(isinstance(x, str) and x in known_roles for x in roles),
               "assignment roles must be referenced in at least one policy version")
        ensure(len(set(roles)) == len(roles) and (actor, tenant) not in scoped,
               "duplicate role or scoped assignment")
        scoped[(actor, tenant)] = set(roles)
    records = document["records"]
    ensure(isinstance(records, list) and 1 <= len(records) <= 3000, "invalid recorded-decision count")
    seen = set()
    for row in records:
        exact(row, "id actor context_tenant resource action policy_version observed", "record")
        for field in ("id", "actor", "context_tenant", "resource"):
            label(row[field], field)
        ensure(row["id"] not in seen, "duplicate evidence record id")
        seen.add(row["id"])
        ensure(row["resource"] in owners and row["context_tenant"] in tenants,
               f"{row['id']}: unknown resource or tenant")
        ensure(isinstance(row["policy_version"], str) and row["policy_version"] in policies,
               f"{row['id']}: unknown historical policy version")
        ensure(row["action"] in ACTIONS and row["observed"] in ("allow", "deny"),
               f"{row['id']}: invalid synthetic action or decision")
    return owners, scoped, policies, records


def expected(record, owners, scoped, roles):
    owner = owners[record["resource"]]
    context = record["context_tenant"]
    if context != owner:
        return {"decision": "deny", "reason": "tenant_context_mismatch",
                "owner_tenant": owner, "matching_roles": []}
    assigned = scoped.get((record["actor"], context), set())
    active = sorted(role for role in assigned if role in roles)
    allowed = [role for role in active if record["action"] in roles[role]]
    if not active:
        reason = "no_scoped_roles"
    elif not allowed:
        reason = "role_does_not_permit_action"
    else:
        reason = "scoped_role_permits"
    return {"decision": "allow" if allowed else "deny", "reason": reason,
            "owner_tenant": owner, "matching_roles": allowed}


def audit(document, baseline, candidate):
    owners, scoped, policies, records = normalize(document)
    ensure(baseline in policies and candidate in policies and baseline != candidate,
           "choose two distinct existing policy versions")
    diffs = []
    before, after = policies[baseline], policies[candidate]
    for role in sorted(before.keys() | after.keys()):
        removed = sorted(set(before.get(role, [])) - set(after.get(role, [])))
        added = sorted(set(after.get(role, [])) - set(before.get(role, [])))
        if added or removed or (role in before) != (role in after):
            diffs.append({"role": role, "added": added, "removed": removed,
                          "defined_before": role in before, "defined_after": role in after})
    results = []
    for row in sorted(records, key=lambda row: row["id"]):
        actual_policy = expected(row, owners, scoped, policies[row["policy_version"]])
        old = expected(row, owners, scoped, before)
        new = expected(row, owners, scoped, after)
        changed = old["decision"] != new["decision"]
        mismatch = row["observed"] != actual_policy["decision"]
        kind = None
        if mismatch:
            kind = "recorded_overgrant" if row["observed"] == "allow" else "recorded_undergrant"
        results.append({"id": row["id"], "actor": row["actor"], "context_tenant": row["context_tenant"],
                        "resource": row["resource"], "action": row["action"],
                        "observed": row["observed"], "historical_policy": row["policy_version"],
                        "expected_at_record": actual_policy, "mismatch": kind,
                        "suggested_review": ADVICE[actual_policy["reason"]] if mismatch else None,
                        "version_comparison": {"baseline": old, "candidate": new,
                                               "changed": changed}})
    counts = Counter(record["mismatch"] for record in results if record["mismatch"] is not None)
    return {"historical_gate": "review_required" if counts else "observations_match_model",
            "baseline_policy": baseline, "candidate_policy": candidate, "role_diff": diffs,
            "record_count": len(results), "mismatch_count": sum(counts.values()),
            "mismatch_types": dict(counts),
            "counterfactual_count": sum(x["version_comparison"]["changed"] for x in results),
            "records": results}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("evidence", type=Path)
    parser.add_argument("--baseline", default="policy-v1")
    parser.add_argument("--candidate", default="policy-v2")
    parser.add_argument("--expected-sha256", help="optional byte digest from a separately trusted source")
    args = parser.parse_args()
    try:
        with args.evidence.open("rb") as source:
            data = source.read(LIMIT + 1)
        ensure(len(data) <= LIMIT, "evidence exceeds size limit")
        actual = hashlib.sha256(data).hexdigest()
        if args.expected_sha256 is not None:
            ensure(HEX.fullmatch(args.expected_sha256) and actual == args.expected_sha256,
                   "evidence bytes differ from supplied SHA-256 checkpoint")
        report = audit(json.loads(data, object_pairs_hook=unique), args.baseline, args.candidate)
        report["input_integrity"] = {"sha256": actual, "independent_pin_supplied": args.expected_sha256 is not None}
    except (OSError, ValueError) as error:
        print(f"Evidence rejected: {error}", file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2, sort_keys=True))
    return int(report["mismatch_count"] > 0)


if __name__ == "__main__":
    sys.exit(main())

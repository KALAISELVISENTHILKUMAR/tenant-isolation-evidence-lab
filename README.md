# Tenant Isolation Evidence Lab

Audit **historical, fictional application authorization decisions** against tenant ownership, tenant-scoped role assignments, and the role-policy version recorded for each event. This is a local and hosted CI evidence and change-review exercise, not a request generator, web service, cloud identity scanner, or tool for reproducing a vulnerability.

## GitHub-hosted verification

[Verified GitHub Actions run](https://github.com/KALAISELVISENTHILKUMAR/tenant-isolation-evidence-lab/actions/runs/48934764237): the aligned sample passed despite two advisory version changes, the recorded overgrant and undergrant were flagged, and a deliberately incorrect integrity pin was rejected without a report. The workflow runs on trusted `main` only (on push or manual dispatch) using checked-in fictional fixtures. View the job summary to inspect the controls, or run `python3 ci_verify.py` in the repository locally. This does not test an application or monitor an environment; do not commit actual tenant records.

## Run the two demos

Python 3.10+ and standard library only. From the repo directory:

```bash
python3 -m unittest discover -v
python3 audit.py aligned.json
python3 audit.py needs-review.json
```

On Windows use `py -3` if needed. The aligned sample has **0 historical mismatches** and still shows **2 counterfactual version changes**. The review sample contains inert records for **1 recorded overgrant and 1 recorded undergrant**. No permission is granted or denied by running the auditor.

| Exit | Meaning |
| --- | --- |
| 0 | Recorded decisions match this model. |
| 1 | One or more records differ from this model; review the JSON report. |
| 2 | Missing, invalid, or integrity-mismatched input; no report. |

## Read the reports

- `expected_at_record` shows the decision, reason, synthetic owner and matching role(s) using the **recorded historical policy**. A tenant context that differs from documented ownership always returns deny; otherwise, the auditor evaluates only assignments scoped to the tenant.
- `mismatch` labels explicit differences between recorded and expected outcomes. `suggested_review` gives a least-privilege investigation recommendation, not an automated change.
- `version_comparison` asks how two explicitly named versions would classify that *same* evidence row, regardless of its historical version. Pass `--baseline policy-v1 --candidate policy-v2` to select versions. This comparison is advisory; it cannot hide a mismatch in the historical audit.
- `role_diff` summarizes defined-role and permission changes, independent of list order.

## Evidence integrity and limits

The fixture is inert JSON. For a reviewed immutable evidence copy, pass `--expected-sha256` and the SHA-256 value from a **separately retained trusted source**. This validates byte equality before parsing; it does not authenticate the producer or prove the records are true or complete. Inspect the reported `independent_pin_supplied` field; without a pin the tool reports the input digest but performs no authenticity check.

This model uses normalized ownership and scope assignments assumed appropriate for the recorded window. Only the role/action definitions are versioned. A real application would need time-versioned ownership and grants, producer trust, triage disposition, scoped break-glass handling and independent evidence retention. No production, account, hostname, credential, real HTTP request, or network interaction is involved. Historical gaps or bad fixture expectations can create misleading reports; review the selected evidence independently.

AI-assisted portfolio lab. An interview-ready extension is adding time-versioned role assignments plus a test demonstrating why applying today's membership to an old decision is wrong.

## Continuous local intake

Audit an independently checkpointed historical export, not a live authorization system.
Supply the expected canonical model SHA-256 through the operator-controlled
command line, not through each request. One stream can replay the same
checkpoint; launch a new stream for a separately approved export. A checksum
printed by the same actor that supplies the evidence is not an independent pin.
Historical model disagreements block; counterfactual version changes alone do
not. In an interview, distinguish those two classes of evidence.

Synthetic smoke demo (both sides of the trust boundary are intentionally local):
```sh
python3 demo_stream.py
```

For CI, send one UTF-8 JSON Lines record per check with exactly
{"request_id":"build-1","model":{...}}. The model is the existing JSON
tenant-evidence document accepted by the file CLI. Use
1–64 ASCII letters, numbers, dots, underscores or hyphens for the request ID.
The record limit is 128 KiB including the newline. The process emits and flushes
one JSON decision per record: pass, block, or invalid. Valid results include a
canonical model SHA-256 for correlation, not a signature. Invalid or oversized
records do not terminate the process. At EOF the exit is 2 for invalid or
empty, 1 for any block and no invalid, otherwise 0. Do not wait for EOF to consume
the response; read stdout continuously, with a caller-owned timeout.

Run the complete suite with python3 -m unittest discover -v.
Use disposable, sanitized local inputs; there are no external connectors.

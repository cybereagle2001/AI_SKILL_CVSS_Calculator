---
name: cvss-scorer
description: >
  Assess software, hardware, and firmware vulnerabilities and produce spec-compliant
  CVSS v3.1 vector strings, deterministic numeric scores (0.0-10.0), and qualitative
  severity ratings across Base, Temporal, and Environmental groups, grounded in
  FIRST CVSS v3.1 (Rev. 1) with explicit multi-version and anti-hallucination guards.
license: MIT
metadata:
  author: Oussama Ben Hadj Dahman (cybereagle2001)
  version: "1.2"
  spec_reference: "references/cvss-v31-specification_r1.pdf"
  tags:
    - first_edition
    - cvss-3.1
    - vulnerability-management
---

# Universal CVSS Scoring Skill (CVSS v3.1 Grounded)

## 1. Core Principles (FIRST CVSS v3.1 Rev. 1 & Cross-Version Rules)
- **Metric Group Separation & Sequence:**
  - **Base (Mandatory):** Intrinsic qualities of the vulnerability constant over time and across deployments, assuming reasonable worst-case impact.
  - **Temporal (Optional):** Time-varying factors (`E`, `RL`, `RC`) that modify the Base score.
  - **Environmental (Optional):** Deployment-specific modifiers (`CR`, `IR`, `AR`, and `M*` modified Base metrics) that refine the score for a given environment.
  - **Cross-Version Note:** Do not treat CVSS v2.0, v3.1, and v4.0 scores as equivalent risk; if CVSS v4.0 is used in a broader pipeline, note its separate Supplemental group rather than forcing v3.1 math onto it.
- **Vector & Attribution Mandatory:** Always publish the versioned vector string alongside any numeric score; never include duplicate metrics.
- **Scoring Assumptions:** Assume the attacker has already identified the vulnerability and possesses baseline knowledge of general configuration/default defenses; place custom mitigations in Environmental rather than Base.
- **Boundary Precision:** Score Exploitability against the *vulnerable component* and Impact against the *impacted component* (taking the worst-case C/I/A outcome across both when Scope is `Changed`). Helper libraries that exist solely to serve a component generally share its scope.

## 2. Execution Workflow
1. **Select Standard:** Default to `3.1` for assessments grounded in `cvss-v31-specification_r1.pdf`; only emit `2.0` or `4.0` when explicitly requested and backed by that version's calculator.
2. **Extract Facts Only:** Map verified technical facts to v3.1 enums:
   - Base: `AV` (`N`/`A`/`L`/`P`), `AC` (`L`/`H`), `PR` (`N`/`L`/`H`), `UI` (`N`/`R`), `S` (`U`/`C`), `C`/`I`/`A` (`N`/`L`/`H`).
   - Temporal: `E` (`X`/`U`/`P`/`F`/`H`), `RL` (`X`/`O`/`T`/`W`/`U`), `RC` (`X`/`U`/`R`/`C`).
   - Environmental: `CR`/`IR`/`AR` (`X`/`L`/`M`/`H`), `MAV`, `MAC`, `MPR`, `MUI`, `MS`, `MC`, `MI`, `MA`.
   - Treat omitted optional metrics as Not Defined (`X`) rather than guessing.
3. **Separate Evidence & Assumptions:** Tag every metric as `evidence` (advisory, patch notes, code/config inspection) or `assumption` (deployment topology, compensating controls, asset criticality).
4. **Compute Deterministically:** Execute equations sequentially (Base → Temporal → Environmental) using a spec-compliant calculator or library implementing Appendix A `Roundup`; never estimate floating-point rounding in prose.
5. **Validate & Emit:** Verify `CVSS:3.1/` prefix, canonical ordering, allowed enums, bounds (`0.0`–`10.0`), and qualitative rating scale:
   - `None` (`0.0`), `Low` (`0.1`–`3.9`), `Medium` (`4.0`–`6.9`), `High` (`7.0`–`8.9`), `Critical` (`9.0`–`10.0`).

## 3. Guardrails Against Hallucinated Scores
- **Refuse Incomplete Base Assessments:** If any required Base metric cannot be determined from evidence or explicitly scoped assumptions, halt numeric scoring and list the exact missing metrics and questions needed.
- **Abstract Mechanics Only:** Document reachability, privilege boundaries, and CIA impact—never exploit payloads or step-by-step attack instructions.
- **Re-Score on State Change:** Trigger a new assessment when patches, advisories, exploit maturity, or environment controls change.
- **Scope-Aware PR Check:** Re-evaluate `PR` weights when `S` changes (`S:C` uses different `PR` constants than `S:U`).

## 4. Reference & RAG Fallback
- **Bundled Spec:** `references/cvss-v31-specification_r1.pdf` (FIRST CVSS v3.1 Rev. 1).
- **When to Trigger Fallback:** Only query/retrieve from this PDF when an edge case is ambiguous—such as `Scope` (`S:U` vs `S:C`) across helper libraries, `Modified` environmental overrides, vector ordering, or Appendix A `Roundup` rules.
- **Citation Rule:** Quote the exact section/page/metric definition retrieved; do not guess formula constants from memory.

## 5. Deterministic Calculator Integration
- **Script Path:** `scripts/cvss_calc.py` (relative to this skill directory).
- **Mandatory Math Step:** Before emitting any numeric score or severity, execute:
  `python3 scripts/cvss_calc.py --version 3.1 --vector "<VECTOR>" --json`
- **Fallback (if unpatched REPL only):** Pipe commands with a timeout and always end with `exit`:
  `printf "set VERSION 3.1\nset MODE paste\nset VECTOR %s\nrun\nexit\n" "$VEC" | python3 scripts/cvss_calc.py`
- **Failure Handling:** If `cvss` is missing or returns `ok: false`, do **not** calculate CVSS math in prose; report the missing dependency/validation error and populate `unresolved_metrics`.
- **Scope Caveat:** For CVSS v3.1 Temporal/Environmental metrics (`E`, `RL`, `RC`, `CR`, `IR`, `AR`, `M*`), verify that the `cvss` library's `clean_vector()` preserves your optional metrics before copying `vector_string` into the final JSON.

## 6. Required Output Contract
Provide:
1. A concise per-metric rationale citing whether each value came from `evidence` or `assumption`.
2. A machine-readable JSON block matching this schema:

```json
{
  "spec_version": "3.1",
  "vector_string": "CVSS:3.1/AV:.../AC:.../PR:.../UI:.../S:.../C:.../I:.../A:...",
  "scores": {
    "base": 0.0,
    "temporal": null,
    "environmental": null
  },
  "severity": {
    "base": "None",
    "effective": "None"
  },
  "evidence_map": {
    "AV": "evidence"
  },
  "assumptions": [],
  "unresolved_metrics": [],
  "attribution": "CVSS v3.1 (FIRST) — vector and score must be published together."
}

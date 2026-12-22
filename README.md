# `cvss-scorer` — Universal CVSS Scoring Skill

A portable AI agent skill for assessing software, hardware, and firmware vulnerabilities and producing spec-compliant CVSS vector strings, deterministic numeric scores (`0.0`–`10.0`), and qualitative severity ratings. Grounded in **FIRST CVSS v3.1 (Revision 1)** with a deterministic Python calculator (`scripts/cvss_calc.py`) and a bundled specification PDF for RAG fallback.

**Author:** Oussama Ben Hadj Dahman (`cybereagle2001`)  
**Version:** `1.2`  
**License:** `MIT`

---

## Directory Structure

```text
cvss-scorer/
├── SKILL.md
├── README.md
├── references/
│   └── cvss-v31-specification_r1.pdf
└── scripts/
    └── cvss_calc.py
```

- `SKILL.md` — Core principles, execution workflow, anti-hallucination guardrails, RAG fallback rules, calculator integration instructions, and required JSON output contract.
- `references/cvss-v31-specification_r1.pdf` — Authoritative FIRST CVSS v3.1 Rev. 1 specification used as an on-demand RAG fallback for ambiguous edge cases.
- `scripts/cvss_calc.py` — Deterministic CLI and interactive REPL calculator backed by the `cvss` Python library (`CVSS3` and `CVSS4`).

---

## Prerequisites & Installation

### 1. Install the `cvss` Python Library

```bash
pip3 install cvss
```

Or on Debian / Kali Linux:

```bash
sudo apt install python3-cvss
```

### 2. Verify the Bundled Specification

Make sure `references/cvss-v31-specification_r1.pdf` is present and not excluded by `.gitignore` or `.dockerignore` when packaging or deploying the skill.

---

## Usage

### Non-Interactive CLI Mode (Recommended for Agents & Pipelines)

Score a CVSS v3.1 vector (with or without the `CVSS:3.1/` prefix) and return structured JSON:

```bash
python3 scripts/cvss_calc.py --version 3.1 --vector "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" --json
```

Example output shape:

```json
{
  "ok": true,
  "spec_version": "3.1",
  "vector_string": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
  "scores": {
    "base": 9.8,
    "temporal": 9.8,
    "environmental": 9.8
  },
  "severities": {
    "base": "Critical",
    "temporal": "Critical",
    "environmental": "Critical"
  }
}
```

Score a CVSS v4.0 vector when explicitly requested:

```bash
python3 scripts/cvss_calc.py --version 4.0 --vector "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N" --json
```

### Interactive Console Mode (For Analysts)

Run without `--vector` to launch the `MalqartCVSS` console:

```bash
python3 scripts/cvss_calc.py
```

Available console commands:

| Command | Description |
| :--- | :--- |
| `set VERSION <3.1\|4.0>` | Select CVSS version (default: `3.1`) |
| `set MODE <interactive\|paste>` | Choose guided prompts or pasted vector |
| `set VECTOR <AV:N/AC:L/...>` | Set the vector string for `paste` mode |
| `show options` | Display active session settings |
| `run` / `exploit` | Validate and compute the score |
| `help` / `?` | Print command help |
| `exit` / `quit` | Exit the console |

---

## How the Skill Uses RAG & Determinism

1. **Evidence vs. Assumptions:** Agents map observed facts to CVSS v3.1 metrics (`AV`, `AC`, `PR`, `UI`, `S`, `C`, `I`, `A`, optional Temporal `E`/`RL`/`RC`, and optional Environmental `CR`/`IR`/`AR`/`M*`), tagging each metric as `evidence` or `assumption`.
2. **RAG Fallback (`references/cvss-v31-specification_r1.pdf`):** Consulted on demand when edge cases arise—such as `Scope` (`S:U` vs. `S:C`) across helper libraries, `PR` weight shifts under changed scope, modified environmental overrides, or Appendix A `Roundup` rules.
3. **Deterministic Math (`scripts/cvss_calc.py`):** Scores and severities are computed by `cvss` rather than estimated in prose. If the library is missing or rejects a vector, the agent must report the error and record unresolved metrics rather than guessing.
4. **Output Contract:** Publishes per-metric rationales plus a JSON block containing `spec_version`, `vector_string`, `scores`, `severity`, `evidence_map`, `assumptions`, `unresolved_metrics`, and FIRST attribution.

---

## Limitations & Notes

- **Cross-Version Non-Equivalence:** Do not compare CVSS v2.0, v3.1, and v4.0 numeric scores as identical risk.
- **Temporal & Environmental Verification:** Confirm that `clean_vector()` preserves optional Temporal/Environmental metrics before copying `vector_string` into downstream reports.
- **Attribution:** Per FIRST CVSS v3.1 terms, always publish both the vector string and the numeric score together.

## Licence
- This AI SKILL is under ©MIT LICENCE for public use and open for developement
- original author : Oussama BEN HADJ DAHMAN (cybereagle2001)

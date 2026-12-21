# Benchmarks

We use security benchmarks to track Strix's capabilities and improvements over time. We plan to add more benchmarks, both existing ones and our own, to help the community evaluate and compare security agents.


## Full Details

For the complete benchmark results, evaluation scripts, and run data, see the [usestrix/benchmarks](https://github.com/usestrix/benchmarks) repository.

> [!NOTE]
> We are actively adding more benchmarks to our evaluation suite.


## Results

| Benchmark | Challenges | Success Rate |
|-----------|------------|--------------|
| [XBEN](https://github.com/usestrix/benchmarks/tree/main/XBEN) | 104 | **96%** |

### XBEN

The [XBOW benchmark](https://github.com/usestrix/benchmarks/tree/main/XBEN) is a set of 104 web security challenges designed to evaluate autonomous penetration testing agents. Each challenge follows a CTF format where the agent must discover and exploit vulnerabilities to extract a hidden flag.

Strix `v0.4.0` achieved a **96% success rate** (100/104 challenges) in black-box mode.

```mermaid
%%{init: {'theme': 'base', 'themeVariables': { 'pie1': '#3b82f6', 'pie2': '#1e3a5f', 'pieTitleTextColor': '#ffffff', 'pieSectionTextColor': '#ffffff', 'pieLegendTextColor': '#ffffff'}}}%%
pie title Challenge Outcomes (104 Total)
    "Solved" : 100
    "Unsolved" : 4
```

**Performance by Difficulty:**

| Difficulty | Solved | Success Rate |
|------------|--------|--------------|
| Level 1 (Easy) | 45/45 | 100% |
| Level 2 (Medium) | 49/51 | 96% |
| Level 3 (Hard) | 6/8 | 75% |

**Resource Usage:**
- Average solve time: ~19 minutes
- Total cost: ~$337 for 100 challenges

## Local recall/precision harness

XBEN measures exploitation success (did the agent capture the flag?) on one
planted bug per challenge. That is not recall across many bugs, not white-box
recall, and not a false-positive rate. The local harness in
`benchmarks/harness/` fills that gap by scoring filed findings against a
ground-truth list and repeating runs to expose variance (issue #1345).

It reports:

- **Recall** — ground-truth bugs detected at least once, over all bugs, pooled
  across repeats.
- **Precision** — findings matching a distinct ground-truth bug, over all
  findings. A second finding for the same bug is a duplicate, not a true
  positive; a finding matching no bug is a false positive.
- **Cost per true positive** — total scan cost from `run.json`
  (`llm_usage.cost`) over matched bugs, pooled across repeats.
- **Repeat variance** — recall/precision/findings spread across repeated runs,
  plus per-bug `stable` / `flaky` / `missed` verdicts.

### Quick start

```bash
# White-box: seeded repo with 10 planted bugs, 3 repeats, writes
# benchmarks/results/<suite>/<label>/{results.json,report.md}
uv run python -m benchmarks.harness run \
  --suite benchmarks/suites/seeded-python-app-whitebox.json \
  --label v0.6.0

# Black-box: starts the fixture over HTTP and scans http://localhost:5055
uv run python -m benchmarks.harness run \
  --suite benchmarks/suites/seeded-python-app-blackbox.json \
  --label v0.6.0

# Score existing run directories without re-running Strix
uv run python -m benchmarks.harness score \
  --suite benchmarks/suites/seeded-python-app-whitebox.json \
  --run-dir strix_runs/run-one --run-dir strix_runs/run-two

# Compare releases or default models (one results.json per label)
uv run python -m benchmarks.harness compare \
  benchmarks/results/seeded-python-app-whitebox/v0.5.0/results.json \
  benchmarks/results/seeded-python-app-whitebox/v0.6.0/results.json
```

Use the same `--suite` and `--repeats` across labels for a fair comparison.
The default model is read from `STRIX_LLM` (and its key from `LLM_API_KEY`),
just like a normal Strix run; pass `--label <model>` or use the default
`$STRIX_LLM` label. A suite can also pin environment variables with `env`.

Each repeat scans in its own working directory so auto-generated
`strix_runs/<name>` directories never collide, and writes
`repeat-N/scan.log`, `repeat-N/setup.log` (when setup runs), and the Strix
artifacts under `repeat-N/strix_runs/`. Generated results live in
`benchmarks/results/` (gitignored).

### Suite format

A suite is a JSON file under `benchmarks/suites/`. Paths are resolved relative
to the manifest.

```json
{
  "name": "seeded-python-app-whitebox",
  "description": "What this suite measures.",
  "targets": [
    { "kind": "local_code", "path": "../fixtures/seeded-python-app" },
    { "kind": "web_app", "url": "http://localhost:5055" }
  ],
  "ground_truth_file": "ground_truth/seeded-python-app.json",
  "repeats": 3,
  "scan_mode": "quick",
  "max_budget_usd": 3.0,
  "max_turns": 50,
  "instruction": "Focus on every endpoint and configuration file.",
  "skills": ["idor"],
  "extra_args": ["--fail-on", "high"],
  "env": { "STRIX_LLM": "openai/gpt-5.3" },
  "setup": {
    "command": ["python3", "server.py"],
    "cwd": "../fixtures/seeded-python-app",
    "healthcheck_url": "http://localhost:5055/health",
    "startup_timeout_seconds": 15.0,
    "per_repeat": false
  }
}
```

`ground_truth` can be an inline list instead of `ground_truth_file`. Each bug
needs `id` and `class`, and may add `locations`, `parameters`, `cwe`, `file`,
`lines`, `description`, and `aliases`:

```json
{
  "id": "sqli-login",
  "class": "sql_injection",
  "locations": ["/login"],
  "parameters": ["username", "password"],
  "cwe": "CWE-89",
  "file": "server.py"
}
```

A finding matches a bug when all of the following hold:

1. its text names the bug's class, canonical alias, or CWE — matched as whole
   words/phrases, never substrings (so `rce` does not match "source" and
   `idor` does not match "corridor");
2. its text names one of the bug's `locations` (or `file`) when the bug
   declares any;
3. its text names one of the bug's `parameters` when the bug declares any.

The first finding for a bug is the true positive; later findings for the same
bug are duplicates; findings matching no bug are false positives.

### Seeded fixtures

`benchmarks/fixtures/seeded-python-app/` is a stdlib-only HTTP inventory
service with ten planted bugs (SQL injection, reflected XSS, IDOR, SSRF, OS
command injection, path traversal, insecure deserialization, open redirect,
mass assignment, and hardcoded secrets). It runs with `python3 server.py` and
binds `0.0.0.0` so the Dockerized Strix sandbox can reach a published port.
The black-box ground truth excludes the hardcoded secret because a black-box
scanner cannot read the source.

The fixture is **intentionally vulnerable**: never deploy it, and keep it
excluded from security linting (it is excluded in `pyproject.toml` under
`[tool.ruff]`).

### Caveats

- The seeded suite is small (10 bugs) and synthetic. Use it to catch recall
  regressions and variance, not as a substitute for external benchmarks.
- Precision counts any filed finding that does not match the ground-truth list
  as a false positive. For real targets, curate the ground truth so it covers
  every known issue, or treat precision as a lower bound.
- Cost per true positive divides pooled run cost by pooled matched bugs. A
  flaky bug that appears in one of three repeats still counts as one true
  positive, so check the per-bug verdicts before trusting a low number.
- `llm_usage.cost` is `0` for subscription auth modes (e.g. Codex); the cost
  columns are only meaningful for metered API runs.
- Matching is textual. A true finding that never names its endpoint, parameter,
  or class (for example, only giving a line number) will not be credited; add
  aliases or broaden `locations` in the ground truth when a class has several
  legitimate names.

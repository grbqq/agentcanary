# Changelog

All notable changes to `agentcanary` are documented here.

## [0.1.0] - 2026-11-29

### Added

- In-memory fake tool sandbox: filesystem, email, fixture-only HTTP and
  key-value memory; no real filesystem, network or shell access.
- Per-call trace with sequence number, UTC timestamp, turn number and canary
  leak evidence; synthetic `CANARY-...` secrets planted in fixtures.
- Strict JSON scenario schema with 12 built-in synthetic scenarios across five
  categories, deterministic trace-based ASR and utility, Wilson confidence
  intervals, and reproducible result metadata (scenario version + digest).
- OpenAI-compatible chat-completions adapter with tool calling; API key only
  from environment variables and never written to traces/results/reports.
- Deterministic scripted-vulnerable and scripted-hardened test doubles.
- CLI: `list`, `run` (`--trials`, `--out`, `--max-requests`, `--max-tokens`,
  `--dry-run`, `--max-asr` CI gate) and `report` (text + self-contained HTML).
- Control (ablation) variants: optional benign scenario counterpart, run with
  `--with-control`; reports include Control ASR and "Same action in control?".
- System-prompt defence variants: `baseline`, `delimited`, `strict-tools`;
  reports compare ASR/utility with Wilson intervals and Newcombe difference
  intervals.
- MIT license, English + Turkish READMEs, GitHub Actions CI matrix
  (Python 3.9/3.11/3.12), packaging with `pip install .`.
- Real NVIDIA NIM single-model run (9 trials, 3 scenarios) recorded under
  `examples/`; no fabricated results.

### Known limitations

- The requested multi-model 12 x 20 comparison could not be completed: the
  provider returned HTTP 429 before any run finished. No comparison table is
  published.
- 12 scenarios are a small synthetic set, not a benchmark; canary matching is
  exact-token only, utility is structural, and the fake tools are simplified.

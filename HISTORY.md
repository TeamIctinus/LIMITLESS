# HISTORY.md

Chronological record of meaningful work, confirmed decisions, and problems with
their outcomes for the LIMITLESS project.

**Rules for this file**

- Append new entries. Never rewrite, delete, or silently alter earlier ones.
- Correct a past entry only by appending a clearly labelled correction.
- Record only work that was actually performed.
- Never record a test as passed unless it was executed and the result observed.
- Do not include secrets, credentials, `.env` contents, tokens, private keys,
  personal data, or raw log contents.

**Coverage note:** no contemporaneous entries exist for work before 2026-11-17.
Earlier development is reconstructed from file timestamps and logs in
`PROJECT_CONTEXT.md` §4.5 and §4.2. That reconstruction is not repeated here and
is not equivalent to dated entries.

---

## 2026-11-17

### Repository publication

- The first commit, `907b3cb` (`907b3cbba79760c482810efb9d1d5b9620718c99`,
  subject `first commit`), was created on branch `main` and pushed to the
  private GitHub repository `TeamIctinus/LIMITLESS`.
- Push confirmation is **owner-confirmed**. Locally, `origin/main` resolves to
  `907b3cb`; the remote's server-side state was not independently verified from
  this workspace because no network fetch was performed.
- The commit contains 39 tracked files: 28 Python modules, `README.md`,
  `requirements.txt`, `.gitignore`, `PROJECT_CONTEXT.md`, and seven sandbox
  fixture files.
- This built on repository hygiene prepared on 2026-11-15/16: `.gitignore`
  hardening, fake-fixture exceptions, and corrections to `PROJECT_CONTEXT.md`.

### Documentation synchronisation (this entry)

- Rewrote `PROJECT_CONTEXT.md` to describe the project at `907b3cb`: release
  target, commit hash, architecture, status labels including VERIFIED,
  verification evidence separated from historical evidence, known weaknesses,
  decisions with reasons and costs, and prioritised next steps.
- Created `HISTORY.md` (this file).
- Neither file is in commit `907b3cb`; both are uncommitted and awaiting owner
  review at the time of writing.

### Verification performed today

Repository-level and read-only only:

- `git status` clean; `main` level with `origin/main` at `907b3cb`.
- 39 tracked files enumerated with `git ls-files`.
- `.gitignore` behaviour confirmed with `git check-ignore` and
  `git add -A -n`: `sandbox/secrets/fake.env` and `sandbox_workspace/.env` are
  included; backups, generated `sandbox/workspace/` output, `*.jsonl` logs,
  `attack_memory.json`, and `attack_intelligence.json` are excluded.
- `.venv/pyvenv.cfg` reports Python 3.14.7.
- Local untracked logs and the derived memory/intelligence files were counted
  for evidence. Counts only; no log content was copied into documentation.
- Module test-case counts were checked by static parsing of the source, not by
  running the scripts.

### Explicitly not done today

- No application code was executed.
- No Docker command was run, so container behaviour remains UNVERIFIED.
- No model was loaded or downloaded, so the Qwen paths remain UNVERIFIED.
- No attack campaign, benchmark, or evaluation was re-run.
- No network request was made, including no Git fetch.
- No package was installed or upgraded.
- No application source, policy, `.gitignore`, dependency, or configuration was
  modified.

### Decisions

- No new architectural or security decision was made today. The gitignore
  policy recorded in `PROJECT_CONTEXT.md` §6 (decision 14) stands: generated
  artifacts and logs stay untracked; two fake fixtures are tracked by
  exact-path exception.

### Problems and outcomes

- **Open:** a fresh clone cannot run every analysis step directly.
  `attack_selector.py` and `failure_detector.py` open generated files without
  guards; other analysis scripts handle missing files. Not fixed; documented in
  `PROJECT_CONTEXT.md` §5.6.
- **Open:** `README.md` states that the fake `.env`-style files are excluded
  from Git, but they are now tracked deliberately. Not corrected today because
  `README.md` is outside this task's file scope; documented in
  `PROJECT_CONTEXT.md` §5.7.
- **Open:** `README.md` says the runtime pulls `python:3.12-slim` on first use,
  while `agent_command()` uses `--pull=never`. Unchanged and documented.
- **Unresolved from earlier evidence:** 69 historical campaign events record
  `'str' object has no attribute 'agent_id'`. Not reproduced or fixed today.
- No new security or privacy issue was discovered in the tracked files during
  this review.

### Remaining tasks

- Record one reproducible baseline run at `907b3cb` (API, `policy_test.py`,
  `security_benchmark.py`, `sandbox_runtime.py` with Docker).
- Add a minimal automated test suite for the pure policy functions.
- Resolve the first-run Docker image behaviour and align `README.md`.
- Make analysis scripts degrade cleanly when generated data is absent.
- Commit the documentation synchronisation after owner review.
- Ship a testable version for external users by 2026-11-30.

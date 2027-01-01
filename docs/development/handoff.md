# Handoff

Read this first when resuming. It states the last clean checkpoint and the
exact next action.

## Last checkpoint

- Milestones completed: **M0-M8** (M8 verified against mocks only).
- **M9 is blocked** on the owner: credentials, model access and a cost cap.
- Working tree: clean after the latest commit on `main`, pushed to `origin`.

## Environment

```bash
uv venv --python 3.12 .venv          # once
uv pip install -e ".[dev]"           # after pyproject.toml exists (M1)
```

## Next step

Continue with **M10 Hardening and Jenkins** (Jenkinsfile, local gate script,
dependency and secret scans, Python 3.11 run), then **M11** (README, docs,
ADRs, presentation), **M12** (distribution checks) and **M13** (acceptance).

To run M9 once approved (owner action; billable). Start with **one model**:
run the plan and the run with `--models claude-haiku` first, then check the
report for `TRUNCATED` results and `unparseable_response` error codes. If
either is common, raise `max_output_tokens` in the profile (thinking tokens
count against it) before running all four models.


```bash
pip install "aisecure[anthropic]"
# credentials: set ANTHROPIC_API_KEY in the environment; never in a file
aisecure hosted verify-models --authorize
aisecure plan --profile claude-smoke                 # read it; note the plan hash
aisecure hosted run --profile claude-smoke --output runs/claude-smoke \
    --authorize --max-cost-usd <approved cap> --confirm-plan <plan hash>
aisecure gate --run runs/claude-smoke --policy hosted
aisecure report --run runs/claude-smoke --format all
```

Checks to run before committing:

```bash
ruff format --check src tests && ruff check src tests && mypy && pytest -q
```

## Open owner decisions

1. Jenkins: approve installing/running a local controller, or accept local
   equivalent gates as the CI evidence.
2. Hosted evaluation: approve API access, the model list and a spending cap.
3. Distribution name and branding (see status.md, "Naming").

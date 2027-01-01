# Handoff

Read this first when resuming. It states the last clean checkpoint and the
exact next action.

## Last checkpoint

- Milestones completed: **M0-M5**, plus the evaluator half of M6.
- Working tree: clean after the latest commit on `main`, pushed to `origin`.

## Environment

```bash
uv venv --python 3.12 .venv          # once
uv pip install -e ".[dev]"           # after pyproject.toml exists (M1)
```

## Next step

Finish **M6** (aggregate metrics, baseline comparison) and build **M7**
(release gate with exit codes, JSON/JUnit/Markdown/HTML reports, deliberate
fixture regression test). Reproduce the current offline result with:

```bash
aisecure run --suite application-boundaries --profile offline --output runs/demo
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

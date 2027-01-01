# Handoff

Read this first when resuming. It states the last clean checkpoint and the
exact next action.

## Last checkpoint

- Milestone completed: **M2 Policy and simulator** (plus the reusable controls of M5).
- Working tree: clean after the M2 commit on `main`, pushed to `origin`.

## Environment

```bash
uv venv --python 3.12 .venv          # once
uv pip install -e ".[dev]"           # after pyproject.toml exists (M1)
```

## Next step

Start **M3 Fixture suites**: three bundled fictional applications under
`src/aisecure/resources/fixtures/`, the YAML scenario loader with reference
validation, and the `application-boundaries` suite. Then M4 (scripted adapter,
synthetic target, runner). Checks to run before committing:

```bash
ruff format --check src tests && ruff check src tests && mypy && pytest -q
```

## Open owner decisions

1. Jenkins: approve installing/running a local controller, or accept local
   equivalent gates as the CI evidence.
2. Hosted evaluation: approve API access, the model list and a spending cap.
3. Distribution name and branding (see status.md, "Naming").

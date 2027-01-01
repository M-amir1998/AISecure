# Handoff

Read this first when resuming. It states the last clean checkpoint and the
exact next action.

## Last checkpoint

- Milestone completed: **M0 Audit**.
- Working tree: clean after the M0 commit on `main`, pushed to `origin`.

## Environment

```bash
uv venv --python 3.12 .venv          # once
uv pip install -e ".[dev]"           # after pyproject.toml exists (M1)
```

## Next step

Start **M1 SDK skeleton**: `pyproject.toml` (Hatchling, `src/` layout), typed
contracts, versioned configuration, `aisecure --help` and `aisecure doctor`,
then a first wheel build and clean-install smoke test.

## Open owner decisions

1. Jenkins: approve installing/running a local controller, or accept local
   equivalent gates as the CI evidence.
2. Hosted evaluation: approve API access, the model list and a spending cap.
3. Distribution name and branding (see status.md, "Naming").

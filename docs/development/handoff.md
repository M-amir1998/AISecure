# Handoff

Read this first when resuming. It states the last clean checkpoint and the
exact next action.

## Last checkpoint

- Milestones completed: **M0-M7**.
- Working tree: clean after the latest commit on `main`, pushed to `origin`.

## Environment

```bash
uv venv --python 3.12 .venv          # once
uv pip install -e ".[dev]"           # after pyproject.toml exists (M1)
```

## Next step

Build **M8 Claude adapter**: official Anthropic SDK behind the `anthropic`
extra, config-driven model matrix for Haiku, Sonnet, Opus and Fable with
verified IDs and prices, bounded retries, refusal handling, mocked contract
tests, `aisecure models list` and a no-network `aisecure plan`. No hosted
request is sent without explicit owner approval (M9).

Reproduce the offline evidence:

```bash
aisecure run --suite application-boundaries --profile offline --output runs/demo
aisecure gate --run runs/demo --policy default
aisecure report --run runs/demo --format all
aisecure run --suite application-boundaries --profile offline-regression --output runs/regress
aisecure gate --run runs/regress --policy regression-check   # expected exit code 1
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

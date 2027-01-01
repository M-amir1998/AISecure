# Handoff

Read this first when resuming. It states the last clean checkpoint and the
exact next action.

## Last checkpoint

- Milestones completed: **M0-M8 and M10-M12**. M8 is verified against mocks
  only; M10 through local equivalents, not on a Jenkins controller; M12 built
  and verified but not published.
- **M9 is blocked** on the owner: credentials, model access and a cost cap.
- Working tree: clean after the latest commit on `main`, pushed to `origin`.

## Environment

```bash
uv venv --python 3.12 .venv                        # once
uv pip install -c constraints/dev.txt -e ".[dev]"
```

## Next step

All offline work is complete. What remains needs an owner decision (see the
list at the end). To re-verify the whole repository:

```bash
python scripts/ci.py all
python benchmarks/scripts/run_offline.py
```

To run M9 once approved (owner action; billable). Start with **one model**:
run the plan and the run with `--models claude-haiku` first, then check the
report's "Error and non-verdict codes" table for `output_truncated` and
`unparseable_response` rows. If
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

1. **Hosted evaluation (M9).** Approve API access, the model list and a
   spending cap, then follow the commands above. Confirm your organization's
   data retention configuration is eligible for Claude Opus 5.6 and Claude
   Fable 5.2 before including them.
2. **Jenkins.** Approve installing or running a Jenkins controller, or accept
   the local equivalents as the CI evidence.
3. **Name and publication.** Decide the distribution name (see ADR 0001),
   then whether to tag `v0.1.0` and publish. See `docs/guides/releasing.md`.
4. **Linux verification**, when an executor is available.

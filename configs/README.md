# configs

Ready-to-edit copies of the configuration bundled inside the package.

| Directory | Contents |
|---|---|
| `gates/` | Release gate policies (`aisecure gate --policy configs/gates/default.yaml`) |
| `profiles/` | Run profiles (`aisecure run --profile configs/profiles/offline.yaml`) |
| `models/` | Model matrix: identifiers, prices and where they were verified (`aisecure plan --matrix configs/models/claude.yaml`) |
| `policies/` | An example permission policy for the policy engine |

The files under `gates/`, `profiles/` and `models/` are kept identical to the packaged
versions by a test, so the names `default`, `offline` and so on work with or
without a checkout. Copy a file before changing it.

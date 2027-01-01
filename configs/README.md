# configs

Ready-to-edit copies of the configuration bundled inside the package.

| Directory | Contents |
|---|---|
| `gates/` | Release gate policies (`aisecure gate --policy configs/gates/default.yaml`) |
| `profiles/` | Run profiles (`aisecure run --profile configs/profiles/offline.yaml`) |
| `policies/` | An example permission policy for the policy engine |

The files under `gates/` and `profiles/` are kept identical to the packaged
versions by a test, so the names `default`, `offline` and so on work with or
without a checkout. Copy a file before changing it.

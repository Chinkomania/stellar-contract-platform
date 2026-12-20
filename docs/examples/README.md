# CI examples

Ready-to-adapt pipeline examples for running the Observatory in CI.

| Example | Platform | What it runs |
| ------- | -------- | ------------ |
| [`gitlab-ci.yml`](gitlab-ci.yml) | GitLab CI | Builds the CLI from a pinned ref, then runs `inspect` (SARIF + JSON), `diff`, `compat --policy-file`, and `verify artifact`, keeping JSON and SARIF artifacts. |

## GitLab CI example

[`gitlab-ci.yml`](gitlab-ci.yml) is a minimal two-stage pipeline:

1. `build-observatory` builds `stellar-contract-platform` from
   `OBSERVATORY_REPO` at the pinned `OBSERVATORY_REF` (tag or commit SHA) with
   `cargo build --release --locked`. It caches `.cargo/registry/` and a dedicated
   `.observatory-target/` directory; bump the cache key when the toolchain or
   build flags change. Inline the built binary as a one-day artifact.
2. `observatory` runs the checks on merge requests, the default branch, and tags,
   writing reports to `observatory-reports/` and uploading them with
   `when: always` for 30 days:

   - `inspect --security --format sarif` to `inspect.sarif`
   - `inspect --security --json` to `inspect.json`
   - `diff --json` to `diff.json`
   - `compat --policy-file --json` to `compat.json`
   - `verify artifact --contract --rpc-fixture --network --json` to `verify.json`

The script runs every command even when one fails, then exits with the first
non-zero CLI exit code, so failures are still gated with the documented codes
(`6` incompatible, `7` verification mismatch, `8` inconclusive). The companion
[`compatibility-policy.yml`](compatibility-policy.yml) is the strict policy file
used by the example; copy and adjust it for your project.

### Required inputs

Override these pipeline variables (or define them as GitLab CI/CD variables) for
your repository:

| Variable | Meaning |
| -------- | ------- |
| `BASELINE_WASM` | Baseline contract WASM for `diff`/`compat`. |
| `CONTRACT_WASM` | Updated contract WASM for `inspect`/`diff`/`compat`/`verify`. |
| `POLICY_FILE` | Compatibility policy document when rules are explicit. |
| `CONTRACT_ID` | Deployed contract id (`C...` StrKey) for `verify artifact`. |
| `RPC_FIXTURE` | Offline `getLedgerEntries` fixture for `verify artifact`. |
| `NETWORK` | Network label for `verify artifact` (for example `testnet`). |

`BASELINE_WASM`, `CONTRACT_WASM`, `POLICY_FILE`, `RPC_FIXTURE`, and `CONTRACT_ID`
default to the repository's demo fixtures so the commands can be smoke-tested
before you replace them with your own build outputs. This build of the CLI
verifies only against a deterministic RPC fixture; the live HTTP transport is
not enabled, so no network calls or secrets are needed. Do not hard-code API
keys, tokens, or webhook secrets in YAML or commit them to the repository; if a
later pipeline step calls the REST API, store the key as a masked/protected
GitLab CI/CD variable and never echo it.

### Run the commands locally

From the repository root after `cargo build --release -p observatory-cli`:

```bash
BIN=target/release/stellar-contract-platform
mkdir -p observatory-reports

"$BIN" inspect fixtures/compat/head.wasm --security --format sarif > observatory-reports/inspect.sarif
"$BIN" inspect fixtures/compat/head.wasm --security --json > observatory-reports/inspect.json
"$BIN" diff fixtures/compat/baseline.wasm fixtures/compat/head.wasm --json > observatory-reports/diff.json
"$BIN" compat fixtures/compat/baseline.wasm fixtures/compat/head.wasm \
  --policy-file docs/examples/compatibility-policy.yml --json > observatory-reports/compat.json
"$BIN" verify artifact fixtures/compat/head.wasm \
  --contract CAEQSCIJBEEQSCIJBEEQSCIJBEEQSCIJBEEQSCIJBEEQSCIJBEEQTD2L \
  --rpc-fixture docs/examples/rpc-fixture.json --network testnet --json \
  > observatory-reports/verify.json
```

The demo `verify` invocation matches `fixtures/compat/head.wasm` and exits `0`.
Replace the inputs with your own artifacts and fixture for real deployments.

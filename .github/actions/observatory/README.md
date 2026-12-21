# Stellar Contract Observatory Action

Composite action that installs the CLI and runs `inspect`, `diff`, or `compat`
against contract artifacts, writing a JSON report.

## Inputs

| Input | Default | Meaning |
| ----- | ------- | ------- |
| `command` | `inspect` | `inspect`, `diff`, or `compat`. |
| `wasm` | required | Artifact to inspect, or updated artifact for `diff`/`compat`. |
| `baseline` | empty | Baseline artifact; required for `diff` and `compat`. |
| `report` | `observatory-report.json` | Path for the JSON report. |
| `security` | `false` | Run bounded interface/artifact heuristics during inspect. |
| `policy-file` | empty | Compatibility policy document inside the workspace; `compat` only. |
| `failure-threshold` | empty | `strict`, `lenient`, or `additive` compatibility failure threshold; `compat` only. |
| `repository` | `Tech-Cred/stellar-contract-platform` | Repository to install from when `path` is empty. |
| `ref` | `main` | Git ref to install. |
| `path` | empty | Local `observatory-cli` crate path; skips the git install. |

`policy-file` is forwarded to `compat --policy-file` and must name an existing
file that resolves inside the workspace. `failure-threshold` is forwarded to
`compat --policy`; `strict` fails on breaking changes (exit `6`), while
`lenient` reports them as notes and exits `0`. Leave both empty to keep the
project/config default policy. The two inputs cannot be combined; the policy
document already defines the rules.

## Outputs

`exit-code` (the CLI exit code) and `report` (the written path).

## Example

```yaml
- uses: actions/checkout@v5
- uses: dtolnay/rust-toolchain@stable
- name: Compatibility gate with a repository policy
  uses: Tech-Cred/stellar-contract-platform/.github/actions/observatory@main
  with:
    command: compat
    baseline: baseline.wasm
    wasm: contract.wasm
    policy-file: .github/observatory-policy.yml
    report: observatory-compat.json
```

Use `continue-on-error: true` on the step when the compatibility report should
be advisory, or inspect `steps.<id>.outputs.exit-code` to gate explicitly.

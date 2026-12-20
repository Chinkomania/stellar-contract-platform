# Compatibility

`compat` applies an explicit policy to the interface diff and returns a verdict
with reasons. It is intentionally not a boolean.

## Statuses

- `compatible` — no breaking change under the active policy.
- `incompatible` — at least one breaking change under the active policy.
- `unknown` — there is not enough information to decide. In particular, when the
  baseline interface is empty there is no public surface to compare, so the
  result is `unknown` rather than `compatible`.

## Policy rules

| Rule | Strict (default) | Lenient |
| ---- | ---------------- | ------- |
| Removing a function | incompatible | note |
| Changing a function signature | incompatible | note |
| Removing a type | incompatible | note |
| Renaming a type (identical shape) | incompatible | note |
| Changing a type definition | incompatible | note |
| Removing an event | incompatible | note |
| Renaming an event (identical shape) | incompatible | note |
| Changing an event | incompatible | note |
| Adding a function, type, or event | compatible | compatible |
| Documentation-only change | compatible | compatible |

Relaxing a rule does **not** hide the change: it is reported as a non-breaking
note with its path and explanation.

## Policy document

`--policy-file <FILE>` loads the rules from a document instead of a preset. The
format follows the configuration conventions and is inferred from the extension:
`.yml`, `.yaml`, `.toml`, or `.json`.

The canonical document maps every change kind to `breaking` or `note` under a
single `rules` key. Every change kind is required, and unknown kinds or actions
are rejected:

```yaml
rules:
  function_added: note
  function_removed: breaking
  function_changed: breaking
  function_renamed: breaking
  type_added: note
  type_removed: breaking
  type_renamed: breaking
  type_changed: breaking
  event_added: note
  event_removed: breaking
  event_renamed: breaking
  event_changed: breaking
```

The same document in TOML:

```toml
[rules]
function_added = "note"
function_removed = "breaking"
function_changed = "breaking"
function_renamed = "breaking"
type_added = "note"
type_removed = "breaking"
type_renamed = "breaking"
type_changed = "breaking"
event_added = "note"
event_removed = "breaking"
event_renamed = "breaking"
event_changed = "breaking"
```

The strict preset is the document above; the lenient preset sets every kind to
`note`. The presets are built from the same rule map, and `--policy` and
`--policy-file` cannot be used together.

### Backward compatibility with legacy documents

Older policy documents used six booleans. They are still accepted and mapped
onto the per-kind rules, so existing `--policy-file` inputs keep working:

```yaml
function_removal_is_breaking: true
signature_change_is_breaking: true
type_removal_is_breaking: true
type_change_is_breaking: true
event_removal_is_breaking: true
event_change_is_breaking: true
```

| Legacy boolean | Change kinds it controls |
| -------------- | ------------------------ |
| `function_removal_is_breaking` | `function_removed` |
| `signature_change_is_breaking` | `function_changed`, `function_renamed` |
| `type_removal_is_breaking` | `type_removed`, `type_renamed` |
| `type_change_is_breaking` | `type_changed` |
| `event_removal_is_breaking` | `event_removed`, `event_renamed` |
| `event_change_is_breaking` | `event_changed` |

All six legacy fields are still required, unknown fields are rejected, and
additions are always `note` in the legacy form (matching the old behavior). A
document cannot mix `rules` with legacy boolean fields.

Serialization always uses the canonical `rules` map. An unknown field, kind, or
action, a missing rule, or a non-boolean legacy value is an invalid-policy error
(exit code `2`) whose message names the offending field or kind. The JSON report
echoes the resolved policy in its canonical `rules` form so a reviewer can see
exactly what was applied.

## Why a policy

Compatibility depends on consumers. A removed event may break an indexer while
being irrelevant to a caller that only invokes functions. The policy makes the
assumption explicit and reviewable rather than baking it into the tool.

## JSON output

```json
{
  "status": "incompatible",
  "policy": {
    "rules": {
      "function_added": "note",
      "function_removed": "breaking",
      "function_changed": "breaking",
      "function_renamed": "breaking",
      "type_added": "note",
      "type_removed": "breaking",
      "type_renamed": "breaking",
      "type_changed": "breaking",
      "event_added": "note",
      "event_removed": "breaking",
      "event_renamed": "breaking",
      "event_changed": "breaking"
    }
  },
  "reasons": [
    { "breaking": true, "path": "function::transfer", "message": "..." }
  ],
  "diff": { "changes": [], "summary": { } }
}
```

The `rules` keys are emitted in the stable change-kind declaration order shown
above (`function_*`, `type_*`, `event_*`), so the serialized policy is
deterministic and suitable for review diffs.

## Exit codes

`compat` exits `6` on `incompatible` and `0` otherwise, so CI can gate merges.

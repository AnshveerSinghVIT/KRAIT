# Detection rules

YARA rules used by Driver Guardian for **defensive triage** of Windows drivers.
Rules answer the narrow question *"is this a known-vulnerable / known-bad
driver?"* — they do not describe how to abuse one. A match here is the only
thing that raises a capability finding to the `known_vulnerable` tier, so the
bar for a rule is high.

## Namespaces

| Directory          | Authority        | Effect |
| ------------------ | ---------------- | ------ |
| `rules/accepted/`  | analyst-reviewed | may set `known_vulnerable` on a finding |
| `rules/candidates/`| draft / generated| informational only; reported, never authoritative |

New rules land in `candidates/`. An analyst reviews them (ideally against the
benign baseline in `C:\Windows\System32\drivers` to check for false positives)
and moves the file to `accepted/` once it is trusted.

## Rule metadata

Every rule should carry this `meta` block so reports stay auditable:

```
meta:
    description = "what known-vulnerable driver / family this identifies"
    reference   = "advisory, CVE, or LOLDrivers entry"
    author      = "who reviewed it"
    date        = "YYYY-MM-DD"
    confidence  = "high | medium | low"
```

Identity rules (matching a specific driver's original vendor strings, version,
or a hash) are strongly preferred over behavioural ones, because a behavioural
rule that keys only on an imported primitive will flag legitimate drivers that
use the same API behind proper access control.

## File extensions

`.yar` and `.yara` files in each namespace directory are compiled. Subdirectories
are not recursed. A file that fails to compile disables the whole set, and the
scanner records the reason in the report rather than failing the scan.

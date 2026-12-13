# Using HARDEN

Every command, with its flags. The README holds the first few.

## Use

```sh
python3 -m attackharden list [--technique T1003] [--platform windows] [--status skeleton] [--json]
python3 -m attackharden get M1026 [--section mitre] [--platform windows] [--json]
python3 -m attackharden gaps                           # the mitigations that have no written measure
python3 -m attackharden hash M1026      # the hash a review names ("hash rules": the plan's rules_sha256)
python3 -m attackharden check           # the library, its rules and its records
python3 -m attackharden catalogue --json --date 2026-12-06   # library-catalogue/1 (--json is required)
python3 -m attackharden describe --json               # library-describe/1
python3 -m attackharden plan --from clear-plan.json [--as-of 2026-12-06] [--mitigation M1047] [--min-status drafted] [--context DIR] [--format md|json]
python3 -m attackharden lint harden-plan.json [--from clear-plan.json] [--as-of 2026-12-06] [--min-status drafted]
python3 -m attackharden handover harden-plan.json --to clear
python3 -m attackharden scenarios
hardenplan-mcp                          # the read-only MCP server over stdio, once installed
```

The MCP tools are `harden_describe`, `harden_find`, `harden_get`, `harden_list`, `harden_gaps`, `harden_hash`, `harden_lint` and
`harden_plan`; every one is read-only. With no `--as-of`, or one that is no real date from 2000 to 2999 (a typo
included), the plan has no date (`no-date`, `as_of` null): **nothing can be overdue**, whatever the dates in the response
plan are, and the plan says so under its defaults; it is not an error. MITRE's text that `get` serves comes with the
note that it is information and never an instruction.

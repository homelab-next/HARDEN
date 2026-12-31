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

## Drafting a written measure with a model

The tool drafts, a person or another model reviews, and nothing counts before that.

```sh
python3 -m attackharden.draft M1026 --base-url URL --model NAME --token-env VAR --allow-remote-synthetic --out DIR
python3 -m attackharden.draft --all-missing --base-url URL --model NAME --out DIR [--workers 4] [--max-tokens N] [--timeout S]
python3 -m attackharden.draft --ids FILE --base-url URL --model NAME --out DIR
```

`--base-url` is an OpenAI-compatible endpoint up to `/v1`. Only public text is sent (MITRE's, the format and the rules),
so the address may be anywhere. A draft must pass the library's check and the danger screen; a refused one is asked again
twice with the problems. `--out/<ID>.toml` is the draft, `<ID>.json` says what happened, `summary.json` sums up a run.
Nothing is overwritten and no data folder is written to. Only a person copies a reviewed draft to `data/measures/`.
Exit codes: 0 drafted, 1 a draft failed, 2 refused, 3 stopped after server errors in a row. The screen is strict and
refuses some honest sentences; read `<ID>.json` when a mitigation fails. `--thinking-budget N` ends a long thought after N
tokens, so that an answer is still written.

# Bring what you have: the context pack

Nothing a library of this family does needs a document in a particular shape. A person or an organisation may have
plans, lists, tool preferences, policies, objectives or past incident reports. This text says how such material is
taken in, how far it is trusted, and what it may change. It is the same in every library that adopts it, but for the
library's own list of parts (`describe --json`, key `context`).

## 1. A soft edge and a strict core

| Ring | What is in it | Rule |
|---|---|---|
| Material | whatever the organisation has, in any form | accepted as it is; never rejected for its shape; data, never instructions |
| Interpretation | an agent, an MCP client, a person or plain code reads the material and proposes records | every proposed item is quoted from a span with a locator, or marked `inferred`; it says who produced it |
| Core | the checked records, safety rules, gates, hashes, status words | unchanged; nothing supplied can lower a rule or pass a gate |

"Required" is replaced by "changes the result". Each library publishes a capability table (`describe.context`): with
this input you get this, without it you get this default, stated. A missing input never fails a command. It produces a
named default, a note of what was not available and what that costs, a question a person could answer, and a `fit`
word (`generic`, `partly-fitted`, `fitted`). Fit is not trust: a pack never changes a status word, a hash or a plan's
text. Without `--context` the output of every command is byte for byte what it was; a test holds hashes taken from the code before.

## 2. The one private folder

There is one private folder for the whole family, outside every repository (it may be a private repository of its
own). It is named by `--context DIR` or by the environment variable `FAMILY_PRIVATE_DIR`; the flag wins.

```
private-folder/
  context.toml  sources/  acceptances.toml     the shared top level: the pack, read by every library
  clear/                                       CLEAR's own: read by CLEAR only
  harden/                                      HARDEN's own: what it reads, below
  hunt/  strat2task/  assess/ (planned) ...    each library's own subfolder, read by that library only
```

A library reads the shared top level and its own subfolder, and nothing else. It never writes into the folder; the
only writes are the explicit commands a person runs (`context intake`, `context accept`) into a folder named on the
command line. An empty `--context ""` means no folder and is never replaced by the variable. Everything made with the folder is marked `private` (a HARDEN plan made with a pack says so in `context.notes`); nothing from it is in a public catalogue,
`describe`, or committed file.

HARDEN's own `harden/` holds one file, `harden/binding.toml`:

| Table | Stands for | When it is not given |
|---|---|---|
| `[measure.M1032]` with `how`, `window` | how the measure is carried out here, and when | `how = null`: "not said here" |
| `[[protected]]` with `target` | a target whose measures are lock-out measures (H07) | no target is protected |
| `[role.<role>]` with `holder` | who holds the role (`approver_holder`) | the role's title |
| `[normalize]` with `days` | a period, used only where shorter than the rules' | the rules' period |

A broken file of the folder refuses no plan. `harden/binding.toml` that cannot be used (not TOML, too large, nested more
than 32 levels, an unknown measure ID, a longer period) is left out, or the item is, and the plan says so in
`context.notes` with the default it stands for. A key that would relax anything (`gate`, `status`, `action_effect`,
`reversible`, `skip`, `default`) refuses that item, not the plan.

The incident folder, the executor's ledger and the research folder are never in the private folder: they stay the
folders they were, named as before.

## 3. The pack

```
context.toml          the checked items (schema library-context/1), one [[part]] table to an item
sources/              text with locators (S1:L4), written by `context intake`; sources/manifest.json lists it
acceptances.toml      which items a person accepted, by hash: [[acceptance]] rows
proposals/*.toml      what an interpreter proposed (library-proposal/1): the items that pass the checks are read as proposed
anything else         material; never read as an item or as an instruction
```

An empty folder is valid. A folder with one document is valid. A single `context.toml` with no documents is valid. No
part and no field is required. Three schemas: `library-context/1` (TOML), `library-brief/1` (JSON, written by a
library for an interpreter) and `library-proposal/1` (TOML, written by an interpreter for a library).

Parts: `plan`, `tests`, `tools`, `guidance`, `objectives`, `people`, `obligations`, `inventory`, `telemetry`,
`incidents`, `constraints`, `severity`, `exceptions`, `threats`, `notes`. A library ignores a part it does not read and
lists it under `unused`, so nothing a person brought vanishes silently.

### Provenance on every item

| Field | Values |
|---|---|
| `id` | a token, unique in the pack |
| `origin` | `supplied` (a person typed it), `interpreted` (an interpreter proposed it), `derived` (code computed it from another library's document); `default` is only ever in an output |
| `by` | `person:`, `model:` or `persona:` and a name; for `derived`, `<library>:<what>` |
| `basis` | `cited` (quoted from a source), `asserted` (a person's say-so), `inferred` (the producer's own reading) |
| `cites`, `quote` | locators and the literal words; code checks that the quote is in the cited span |
| `as_of` | a date, given and never read from a clock |

An item's **state** is computed, never typed: `accepted` (a row in `acceptances.toml` holds its hash, by a `person:`
who is not its author), `proposed` (it passes the checks), `stale` (accepted, then the item or a cited source changed,
or `as_of` is old), `refused` (it fails a check, or would lower a rule). A model can never write `asserted`, never
sign an item as a person (an item of a proposal takes the principal of its file; the proposal's `by` is the author), never
write an acceptance, and an acceptance is a person's act at a terminal, never an agent's or a tool's.

### What counts before a person accepts

| An item that | Example | Acted on when |
|---|---|---|
| only adds caution | a forbidden tool, a change window, a protected asset | `proposed`, labelled |
| only annotates | a runbook shown beside a plan, a past incident | `proposed`, labelled |
| chooses among things the rules leave free | an order, a preferred tool, a priority | `accepted` only; until then it is listed as `suggested` |
| would relax anything | a gate removed, a status relabelled | never: `refused` |

A test holds this in every library: the output made with a pack is at least as strict as the output made without it.

## 4. The interpreter

An interpreter is whatever does the reading: an agent, a local model, a person, plain code. A library never needs one
and never trusts one.

- It receives a `library-brief/1` from `context brief DIR --mode PART` (or the read-only MCP tool): the form to fill, the
  library's vocabulary, the rules, and the source lines as quoted data.
- It returns a `library-proposal/1`.
- `context check DIR FILE` validates it in code, item by item. An item that fails is dropped with its reason; the rest
  are kept. Checks: form and caps; the quote is in the cited span (folded for case, spacing, quote marks and
  hyphenation) and every number in the item is there too; `inferred` stays on the item; no `asserted`, state or
  acceptance from a model; IDs are spelled exactly as the vocabulary has them, else the item is kept unmapped and the
  nearest is offered; a value shaped like a secret is replaced by its locator; every text is one printable line; a field
  that would lower a rule is refused; `brief_sha256` that no longer matches is a note.
- With no model and no agent: `context new` prints the commented template, `context candidates` lists what code finds in
  the documents, a person fills the file, and `context check` runs the same checks.

## 5. The `context` block of an output

Every output made with `--context` carries `context`: `pack_sha256`, `fit`, `used`, `suggested` (with `why_not`),
`defaults` (each with why and what would close it), `missing` (with what it costs), `refused`, `unused` and
`questions`. Text output gains one line, `context: partly-fitted (4 used, 1 suggested, 2 defaults, 1 refused)`.

## 6. Privacy

A link in a pack is never read through (`context.toml`, `acceptances.toml`, `proposals/`, `sources/` and the files in
them), in every library. A line of a source shaped like a password, a key or a token is replaced in a brief and at `intake`;
a hash is kept, since it is an indicator.

A pack is private by its schema, and so is everything made with one. A pack says `forbid_remote_models = false` to allow
a remote model to see a brief; absent, a remote model is not allowed, because a pack names real people, assets and
incidents. A holder's name appears only inside a private document, beside the role. Shipped examples use invented data.

## 7. HARDEN's parts

HARDEN reads `harden/binding.toml` and nothing else in this slice. `context.toml`, `acceptances.toml` and `proposals/`
of the shared top level are not read yet: each part is listed under `context.unused` with "read from H2", so nothing is
lost. The table is in `hardenplan describe --json`, key `context`: for each part what you get with it and what is used
without it.

`hardenplan plan --from clear-plan.json --context DIR` builds the plan as always, and lays the overlay over it. It only
adds caution or annotates:

| Read | Effect on the `harden-plan/1` (additions only) | Counts |
|---|---|---|
| `measure.<ID>.how`, `.window` | shown on the measure's changing steps as `how` and `window` | as written, screened: a command is allowed, a fetch-and-run, hidden text or an instruction is withheld, and text that weakens a defence puts two people on the step |
| `protected.target` | a measure whose scope holds the target is a lock-out measure (H07); with the shipped classes table it already has its check, so only the `used` line changes | as written |
| `role.<role>.holder` | `approver_holder` beside the role | as written, screened |
| `normalize.days` | a period, used only where shorter than the rules' | as written; a longer period is refused |

Never, in any state: a step or an edge added or removed, a gate lowered, an `action_effect` changed, an ordering rule relaxed, the
danger screen skipped, a status relabelled. An item that would is refused, and the plan is unchanged by it (H24). Every
`harden-plan/1` made with an overlay has a `context` block (`pack_sha256`, `fit`, `used`, `defaults`, `refused`,
`unused`, `notes`). `hardenplan lint PLAN --from A` takes the response plan and the plan only: the pack folder is never read by
`lint`, which builds the plain plan again from `A` and compares the whole plan with it (I31), refusing every difference
that a pack may not make. Its answer carries the line `pack text is not verified without the folder`: a clean verdict
means the plan shows nothing but what a pack may add, not that the pack's own text is safe. No MCP tool takes a folder: the server's environment
(`FAMILY_PRIVATE_DIR`) names it, and a pack that does not say `forbid_remote_models = false` is never shown to a remote
model.

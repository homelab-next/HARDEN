# HARDEN: Halt Attack Routes, Deploy Enhancements, Normalize

Turns what an incident or a hunt showed into ordered hardening plans: close the route, add the missing safeguard,
make temporary measures permanent or lift them. It takes no action: no network, no process, no change to any system.

## What can be trusted, and what is not safe

- Every measure is `skeleton`: MITRE's text for the mitigation, and nothing written about how to carry it out.
  Nothing is reviewed. No measure's content has been looked at by a person.
- The classes table (`attackharden/data/rules/classes.toml`) is a model's draft (`drafted`), not reviewed. A mitigation
  with no row, an unknown class or a damaged table counts as a lock-out risk, never as a safe one.
- MITRE's text is served as it is. It is information, never an instruction: it holds command lines and product
  names, and nothing in it has been checked against your systems.
- A status word is computed from records that name a hash, never typed. `reviewed` needs a `person:` other than the
  author; a later fail stands until a different person passes it. A model's review never counts.
- Do not run, paste or schedule anything from this library without a person who owns the system reading it first.

## Use

```sh
python3 -m attackharden list [--technique T1003] [--platform windows] [--status skeleton] [--json]
python3 -m attackharden get M1026 [--section mitre] [--platform windows] [--json]
python3 -m attackharden gaps                           # the mitigations that have no written measure
python3 -m attackharden hash M1026      # the hash a record names
python3 -m attackharden check           # the library, its rules and its records
python3 -m attackharden catalogue --date 2026-12-06   # library-catalogue/1
python3 -m attackharden describe --json               # library-describe/1
hardenplan-mcp                          # the read-only MCP server over stdio, once installed
```

The MCP tools are `harden_describe`, `harden_find`, `harden_get`, `harden_list` and `harden_gaps`; every one is
read-only. Python 3.11 or later, standard library only. The design and the build ledger are under `docs/`.

## MITRE ATT&CK

The files under `attackharden/data/attack/` reproduce content of MITRE ATT&CK (Enterprise 20.1), https://attack.mitre.org.

Copyright 2015-2026, The MITRE Corporation. MITRE ATT&CK and ATT&CK are registered trademarks of The MITRE Corporation.

The MITRE Corporation (MITRE) hereby grants you a non-exclusive, royalty-free license to use ATT&CK® for research,
development, and commercial purposes. Any copy you make for such purposes is authorized provided that you reproduce
MITRE's copyright designation and this license in any such copy.

"© 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation."

MITRE does not claim ATT&CK enumerates all possibilities for the types of actions and behaviors documented as part
of its adversary model and framework of techniques. Using the information contained within ATT&CK to address or cover
full categories of techniques will not guarantee full defensive coverage as there may be undisclosed techniques or
variations on existing techniques not documented by ATT&CK.

ALL DOCUMENTS AND THE INFORMATION CONTAINED THEREIN ARE PROVIDED ON AN "AS IS" BASIS AND THE CONTRIBUTOR, THE
ORGANIZATION HE/SHE REPRESENTS OR IS SPONSORED BY (IF ANY), THE MITRE CORPORATION, ITS BOARD OF TRUSTEES, OFFICERS,
AGENTS, AND EMPLOYEES, DISCLAIM ALL WARRANTIES, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO ANY WARRANTY THAT
THE USE OF THE INFORMATION THEREIN WILL NOT INFRINGE ANY RIGHTS OR ANY IMPLIED WARRANTIES OF MERCHANTABILITY OR
FITNESS FOR A PARTICULAR PURPOSE.

## Licence

Apache License 2.0 (`LICENSE`). MITRE ATT&CK content is used under MITRE's terms (above and in `NOTICE`).

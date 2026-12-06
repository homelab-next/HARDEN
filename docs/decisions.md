# Owner decisions (these override the design and plan where they differ)

Dated 2026-12-06.

- Name `HARDEN: Halt Attack Routes, Deploy Enhancements, Normalize`. Package `attackharden`, command `hardenplan`.
  Apache-2.0. Public library; owner-specific data lives in a separate private overlay (`FAMILY_PRIVATE_DIR` / `--context`).
- HARDEN only produces plans. It takes no action, makes no network contact and holds no credentials.
- Follow what HUNT and CLEAR learned: independent linter written apart from the planner, adversarial reviews before
  anything is trusted, the shared data contract from the first commit (describe, catalogue, library-answer, exit code 3),
  the one private overlay (`--context DIR` or `FAMILY_PRIVATE_DIR`, own subfolder `harden/`), nothing required or
  refused (missing input degrades with stated defaults), only a person passes gates.
- Input from CLEAR's hand-over (`handover.harden`), HUNT's evasion gaps (`hunt gaps`), ATT&CK mitigations.
- Severity words, roles and effect labels are the ones CLEAR uses.

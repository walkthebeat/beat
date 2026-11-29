# Working on walkthebeat/beat

This repository is public. Commits are authored as `support@walkthebeat.dev`, and nothing personal goes in
them: no names, home paths, account ids or private hosts.

## Commits and pull requests

Most commits here are written by an agent and read by a person. Write them for someone who has not read the code.

- **Subject:** what changed, in plain words, at most 72 characters. "Grading writes a JSON record for each run", not
  "eval: typed rows; record-<rev>.json (L22)".
- **Body,** for anything bigger than a typo, three short paragraphs:
  - **Why:** the problem, in one or two sentences.
  - **What changes:** what someone using or working on this repository will notice: a new command, changed
    behaviour, anything that breaks.
  - **Tested:** how, and what was not tested.
- **Plain sentences.** One idea per sentence. No chains of colons, semicolons and brackets. Explain a term the first
  time it appears.
- **References last.** Decision ids (L22, P37), issue and PR numbers go on a final `Refs:` line, never in place of
  the explanation.
- **Pull requests** have the same shape, a little longer: a reviewer should understand the change from the
  description alone, before opening the diff.

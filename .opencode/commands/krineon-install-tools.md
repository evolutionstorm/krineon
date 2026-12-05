---
description: Preview or install Krineon helper tools (core, python, static, web, kernel, rust, all)
---

Run Krineon's helper tool setup step:

1. First run a non-mutating dry-run preview:
   `scripts/krineon install-tools $ARGUMENTS`
   (If `$ARGUMENTS` is empty, pass `--tier all` to preview the full stack.)
2. Show the user what is already installed vs missing and confirm before running with `--apply`.
3. After `--apply`, report the newly available tools from the automatic `tool_probe.py` verification and print the `source ~/.local/share/krineon/tools/env.sh` helper.

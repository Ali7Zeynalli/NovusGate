---
name: bash-safety-check-heredoc-removals
description: A Bash command whose heredoc holds removal lines is denied whole by the built-in safety check; build test stands that need no removals
metadata:
  type: feedback
---

A single Bash call that wrote several stand scripts by heredoc was denied as a whole by Claude Code's built-in safety check ("could not be checked for dangerous rm operations"), 2026-12-24, NovusGate host-setup work. The scripts contained removal lines meant to run inside a throwaway container, and the call also removed a test container. Nothing in the call ran, so none of the files existed afterwards.

**Why:** the check cannot parse removals inside heredocs and refuses the whole command; its message forbids sending the removal part again by any means.

**How to apply:** (my interpretation) keep heredoc-written scripts free of removal lines, and design stands so that no reset is needed: one fresh `docker run --rm` container per scenario, stopped with `docker stop`. Write files that must contain such lines with the Write tool. A container that the denied command wanted to remove stays for the user: say so and give them the command. See also [[scripted-edit-pitfalls]] and [[wsl-docker-shim-dollar-expansion]].

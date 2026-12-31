---
name: help-tip-every-input
description: "Every input needs a \"?\" (what / who / effect); every page and tab needs a \"?\" (purpose / does / rules / how); en+az"
metadata:
  node_type: memory
  type: feedback
  originSessionId: 43f59deb-fd0c-48be-9442-95a0aa4fec7c
  modified: 2026-10-15T13:12:08.304Z
---

User requirement (2026-10-15, "unutma"): in every section of the panel (and Center), every input/setting gets a "?" help marker. Clicking or hovering it explains three things: what the field is, who needs it and why, and what happens when it is set or changed (including risks).

**Why:** the user wants the panel understandable without outside docs; operators should not have to guess what a field does.
**How to apply:** any new or changed input ships with its help text (en + az i18n, same as all UI text, see [[novusgate-rebuild-roadmap]]); reviews should flag an input without one.

User requirement (2026-12-23): every section (page) and every tab also gets its own "?": clicked, it explains what the section is for, what it does, which rules apply and how to use it. Built as `PageHelp` with `helpPages:<key>.purpose|does|rules|how`; `web/tests/pageHelp.test.mjs` fails for a page or tab without one. Button names quoted in a help text must match the panel's own i18n text in that language.

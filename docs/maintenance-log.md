# Maintenance log

One row per change, newest first. "Ruled out" saves the next session a detour.

| Date | Task | Result | Ruled out |
|---|---|---|---|
| 2026-12-27 | Add formal verification and pstack, as the owner asked | `TestPrivateKeyAllStates` checks the key handling for any number of lines; found and fixed a key shown after 8 other lines | TLA+ model, pstack for the whole account (ADR 0009) |
| 2026-12-27 | Drop the limit of one change per session, as the owner asked | As much as needed, one pull request after the other | Several changes in one pull request: harder to undo |
| 2026-12-27 | Rebuild the engine for 0.2.0 | 83 patterns; `run`, `--secret-env`; checks and releases automated | PTY wrapper, entropy detection, TLA+ model (ADR 0006, 0007) |

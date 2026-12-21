# GHOST — 10-Milestone Development Plan

This plan is the execution checklist for the repository README. Milestones are sequential; later capabilities depend on the safety and reliability work in earlier milestones.

## Milestone status

| # | Milestone | Status |
|---|---|---|
| 1 | Repository & Engineering Foundation | Planned |
| 2 | Reliable Desktop & Backend Runtime | Planned |
| 3 | Secure API & Data Foundation | Planned |
| 4 | Complete Desktop Chat Experience | Planned |
| 5 | Hybrid AI Runtime & Resource Manager | Planned |
| 6 | Safety Core, Permissions & Audit | Planned |
| 7 | File & Software Project Intelligence | Planned |
| 8 | Persistent Memory & Personalization | Planned |
| 9 | Voice, Integrations & Automation | Planned |
| 10 | Release, Installer & Quality | Planned |

## Execution rules

- A milestone is complete only when its exit criteria and tests pass.
- Keep pull requests scoped to one milestone.
- Review diffs before merging.
- Preserve user data and existing working features.
- Document architecture decisions and migration steps.
- Security and approval enforcement must live outside the language model.

## First work item: M1

1. Connect the existing local GHOST starter project to this repository.
2. Inspect local Git status and preserve any uncommitted changes.
3. Add a suitable `.gitignore` for Python, Node, Rust/Tauri, secrets, databases, and generated installers.
4. Add setup and development instructions that match the actual scripts.
5. Run backend tests, frontend typecheck/build, and Tauri development launch.
6. Commit the verified baseline.

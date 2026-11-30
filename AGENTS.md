# Repository Guidelines

## Project structure and scope

[PRD.md](PRD.md) is the baseline draft for Application Live Debugger, a Rust and Aya debugger for inspecting running applications on Linux. The checkout currently contains the specification only. Source code, tests, and assets have no assigned directories yet.

Use §2.1 to place a change in the roadmap, §3.2 to identify the responsible module, and §9 to find the release gate. Phase 1 covers the single-host runtime, CLI, and MCP interface. The web dashboard belongs to Phase 2.

## Development commands

Run `rg -n '^## ' PRD.md` to list the main sections or `rg -n 'NFR-01' PRD.md` to locate the capture-correctness target. There is no local build or run command yet. Once a Cargo workspace exists, use `cargo fmt --check` for formatting, `cargo clippy` for linting, and `cargo test` for the Rust test suite.

## Style and naming

When editing the PRD, follow its Traditional Chinese prose, numbered headings, and requirement tables. Preserve identifiers such as `FR-101` and `NFR-01` so acceptance criteria remain traceable. Keep proposed targets labeled as proposals until measurements are available.

## Testing guidelines

For Phase 1 runtime changes, use an isolated Linux x86-64 runner with kernel 6.6 LTS and DWARF from the exact fixture build. Compare captured values against known fixture values. NFR-01 calls for at least 100 known cases and requires every value reported as successfully captured to be correct. Include optimized-out variables and verify their explicit status.

## Commits and pull requests

This checkout has no Git history to establish a commit convention. Use a short subject naming the change, such as `Clarify release fixture acceptance criteria`. In a pull request, identify the phase and requirement, describe the behavior change, and include the fixture results or specification checks used to verify it.

## Agent instructions

For structural codebase exploration, use the installed `codebase-memory` skill.

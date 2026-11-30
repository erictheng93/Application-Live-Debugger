# Phase 1 Aya backend

The agent passes a host-authorized plan, pinned executable descriptor, and target revalidation callback to `ald_probe::Session::attach`. For return mode, callers must have exact-build evidence that the selected function and its callees cannot unwind through the probed frame. The agent enforces this before resolving or attaching. Each session owns its ring, maps, process-scoped uprobes and kernel hooks that revoke capture on exec or credential changes. The agent owns cancellation, timeout polling, aggregate process quotas and redaction. Only the agent should consume `RawEvent`. Configure 1% sampling for normal sessions or explicitly select 100% for test fixtures.

To compile the deployment object, install Rust nightly 2026-09-28 with `rust-src` and put bpf-linker 0.13.0 on PATH or in the ignored directory `target/ald-tools/`. Run `probe/build-ebpf.sh`. Deploy `probe/target/bpfel-unknown-none/release/ald-ebpf` as an administrator-owned artifact. The host runtime loads the precompiled object.

The host checks the running kernel’s BTF layout for the x86-64 general-purpose registers. Credential monitoring uses one kernel perf descriptor per possible CPU. All possible CPUs must be online at attach time (up to 1024).

Run `probe/check-kernel.sh` to build the backend and execute its acceptance fixture on the isolated x86-64 Linux 6.6 runner. This also needs the root project's pinned Rust toolchain with the `x86_64-unknown-linux-musl` target and Docker.

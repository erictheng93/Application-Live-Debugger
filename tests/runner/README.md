# Linux 6.6 acceptance runner

Run `tests/runner/run.sh` from the repository to boot an ephemeral x86-64 Linux 6.6.142 guest. The guest checks the uprobe PMU, mounts tracefs and bpffs, and creates and removes a BPF map. Docker supplies QEMU. On an x86-64 Docker host with an accessible KVM device, the runner uses hardware virtualization. Other hosts use software CPU emulation. Set `ALD_ACCEL=kvm` to require KVM or `ALD_ACCEL=tcg` to select emulation. Guest root has no network, host disk or privileged Docker access. The first build needs internet access to fetch the pinned Alpine images and kernel.

To execute a job, stage static Linux x86-64 executables and a shell script named `run` in one directory. The guest copies the files into RAM and executes the script in `/work`. The runner forwards serial output and returns the job's exit code. Store output on the host to retain results. Set `ALD_TIMEOUT` for jobs exceeding the default 300 seconds.

```sh
cargo build --locked --release --target x86_64-unknown-linux-musl --bin ald-fixture
payload=$(mktemp -d)
cp target/x86_64-unknown-linux-musl/release/ald-fixture tests/fixture_truth.py "$payload/"
echo 'python3 fixture_truth.py ./ald-fixture' > "$payload/run"
tests/runner/run.sh "$payload"
```

Record the selected accelerator with every benchmark. TCG timings include software CPU emulation. Use the intended hardware for release performance measurements.

Every guest run prints one `ALD_ENV` JSON line before the job starts: kernel, CPU model, QEMU version, accelerator, rustc, the eBPF nightly, bpf-linker, build flags, git commit and SHA-256 of every payload file (agent, eBPF object, fixtures, harness scripts) and of the runner scripts. `tests/acceptance/report.py` refuses logs whose agent or eBPF digests, commit or accelerator differ. With `ALD_ACCEL=kvm` the runner opens `/dev/kvm` read-write inside the capability-less container first and exits 2 if that fails. On a GitHub-hosted runner the device needs mode 0666 (udev rule in `.github/workflows/phase-one.yml`).

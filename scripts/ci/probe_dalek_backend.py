#!/usr/bin/env python3
"""RUSTSEC-2026-0620 semantic probe: build curve25519-dalek 4.x as this job would, and look.

check_dalek_avx512.py reads the build files for settings that could compile the AVX-512 (IFMA)
backend of curve25519-dalek 4.x. This probe does not depend on reading them: it builds every
curve25519-dalek below 5.1.0 in Cargo.lock with the repo's own toolchain, .cargo config and
the job's environment (RUSTFLAGS and friends are inherited, not set), then fails if
(the same signals as citrate-comms#73's check_dalek_build.py; keep them in step)

1. the build script reported cfg(nightly), or a backend other than serial, fiat or simd, in
   cargo's JSON build-script-executed message;
2. the compiled rlib carries AVX-512 IFMA code: a vpmadd52luq/vpmadd52huq instruction
   (objdump -d) or an ifma symbol (nm -C);
3. the probe is blind: no build-script message or rlib, no objdump or nm, a target that is not
   x86_64, or the control fails (the default build must show the AVX2 backend's symbols, so an
   empty scan means "absent", not "unread").

It builds the dev profile: this workspace's release profile uses LTO, which leaves LLVM bitcode
in the rlib that objdump and nm cannot read (the AVX2 control would then fail closed). The cfgs
that select the backend come from the toolchain, RUSTFLAGS and the build script, not from the
profile.

Measured 2026-11-29 on citrate-core-linux-build (stable 1.98.1, x86_64): the default release
build of 4.1.3 has 0 IFMA symbols; with RUSTC_BOOTSTRAP=1 and RUSTFLAGS=--cfg=nightly it has
44 (and the build script still emits no nightly cfg, which is why the code is checked).

Scope: a probe proves the one job it runs in: its toolchain, target, .cargo config and
environment. Here that is the dalek-0620 job, x86_64 Linux with the pinned 1.98.1. A build with another
toolchain, target or flags needs its own run (--target for its triple).

--self-test builds the same crate with RUSTC_BOOTSTRAP=1 and RUSTFLAGS=--cfg=nightly and fails
unless the probe detects the backend.

Usage: probe_dalek_backend.py [--self-test] [--lock Cargo.lock] [--target TRIPLE] [--target-dir DIR]
"""
import argparse
import json
import os
import platform
import shutil
import re
import subprocess
import sys
from pathlib import Path

ADVISORY = "RUSTSEC-2026-0620"
FIXED = (5, 1, 0)
IFMA = re.compile(r"ifma", re.IGNORECASE)
IFMA_INSN = re.compile(r"\bvpmadd52[lh]uq\b")
AVX2 = re.compile(r"avx2")
OK_BACKENDS = {"serial", "fiat", "simd"}
PROFILE: list[str] = []  # dev: see the docstring


def vtuple(v: str) -> tuple[int, ...]:
    return tuple(int(p) for p in v.split("-")[0].split("+")[0].split(".")[:3])


def old_versions(lock_path: Path) -> list[str]:
    # Cargo.lock writes each package as name = "..." then version = "..."; no TOML parser needed.
    text = lock_path.read_text(encoding="utf-8")
    found = re.findall(r'^name = "curve25519-dalek"\nversion = "([^"]+)"$', text, re.MULTILINE)
    return sorted({v for v in found if vtuple(v) < FIXED})


def probe(version: str, target_dir: Path, env: dict, triple: str | None = None) -> list[str]:
    """Build curve25519-dalek@version and return the findings (empty = backend not compiled)."""
    cmd = ["cargo", "build", "--locked", *PROFILE, "-p", f"curve25519-dalek@{version}", "--message-format=json"]
    if triple:
        cmd += ["--target", triple]
    r = subprocess.run(cmd, env={**env, "CARGO_TARGET_DIR": str(target_dir)}, capture_output=True, text=True)
    if r.returncode != 0:
        return [f"curve25519-dalek {version}: the probe build failed:\n{r.stderr[-2000:]}"]
    rlib = None
    cfgs = None
    for line in r.stdout.splitlines():
        try:
            m = json.loads(line)
        except ValueError:
            continue
        if f"curve25519-dalek@{version}" not in m.get("package_id", "") and f"curve25519-dalek#{version}" not in m.get("package_id", ""):
            continue
        if m.get("reason") == "compiler-artifact" and m.get("target", {}).get("name") == "curve25519_dalek":
            rlib = next((f for f in m.get("filenames", []) if f.endswith(".rlib")), rlib)
        if m.get("reason") == "build-script-executed":
            cfgs = m.get("cfgs")
    findings = []
    if not isinstance(cfgs, list):
        return [f"curve25519-dalek {version}: blind: cargo reported no build-script message for it"]
    if rlib is None:
        return [f"curve25519-dalek {version}: blind: no rlib in the build output"]
    if "nightly" in cfgs:
        findings.append(f"curve25519-dalek {version}: its build script set cfg(nightly) (a nightly compiler)")
    backends = {m.group(1) for c in cfgs if (m := re.fullmatch(r'curve25519_dalek_backend="?([a-z0-9_]+)"?', c))}
    if not backends or not backends <= OK_BACKENDS:
        findings.append(f"curve25519-dalek {version}: backend cfg {sorted(backends) or 'missing'} is not one of {sorted(OK_BACKENDS)}")
    dis = subprocess.run(["objdump", "-d", rlib], capture_output=True, text=True)
    if dis.returncode != 0:
        return findings + [f"curve25519-dalek {version}: blind: objdump could not read {rlib}: {dis.stderr[-300:]}"]
    if IFMA_INSN.search(dis.stdout):
        findings.append(f"curve25519-dalek {version}: AVX-512 IFMA instructions (vpmadd52*) in {Path(rlib).name}")
    nm = subprocess.run(["nm", "-C", rlib], capture_output=True, text=True)
    if nm.returncode != 0:
        return findings + [f"curve25519-dalek {version}: blind: nm could not read {rlib}: {nm.stderr[-300:]}"]
    hits = sorted({l.split()[-1] for l in nm.stdout.splitlines() if IFMA.search(l)})
    if hits:
        findings.append(f"curve25519-dalek {version}: {len(hits)} AVX-512 IFMA symbol(s) in {Path(rlib).name}, e.g. {hits[0]}")
    if not AVX2.search(nm.stdout):
        findings.append(f"curve25519-dalek {version}: control failed: no AVX2 backend symbols, so the scan may be blind")
    return findings


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--lock", default="Cargo.lock")
    ap.add_argument("--target", default=None, help="target triple (default: the host)")
    ap.add_argument("--target-dir", default="target/dalek-probe")
    args = ap.parse_args()
    arch = args.target.split("-")[0] if args.target else platform.machine()
    if arch not in ("x86_64", "AMD64"):
        print(f"{ADVISORY} probe: blind: must probe an x86_64 target (AVX-512 is x86_64 only), not {arch}")
        sys.exit(1)
    for tool in ("cargo", "objdump", "nm"):
        if shutil.which(tool) is None:
            print(f"{ADVISORY} probe: blind: {tool} not found")
            sys.exit(1)
    versions = old_versions(Path(args.lock))
    if not versions:
        print(f"{ADVISORY} probe: no curve25519-dalek below 5.1.0 in {args.lock}: the acceptance is stale, remove it")
        sys.exit(1)
    target = Path(args.target_dir)
    if args.self_test:
        env = {**os.environ, "RUSTC_BOOTSTRAP": "1", "RUSTFLAGS": (os.environ.get("RUSTFLAGS", "") + " --cfg=nightly").strip()}
        missed = {}
        for v in versions:
            found = probe(v, target / "self-test", env, args.target)
            if not any("IFMA" in f and "control" not in f for f in found):
                missed[v] = found
        if missed:
            print(f"{ADVISORY} probe self-test FAILED: the forced backend was not detected:",
                  *(f"{v}: {f}" for v, fs in missed.items() for f in (fs or ["no findings"])), sep="\n  ")
            sys.exit(1)
        print(f"{ADVISORY} probe self-test: the forced AVX-512 backend is detected ({', '.join(versions)})")
        return
    findings = [f for v in versions for f in probe(v, target / "job", dict(os.environ), args.target)]
    if findings:
        print(f"{ADVISORY} probe failed:", *findings, sep="\n  ")
        sys.exit(1)
    print(f"{ADVISORY} probe: curve25519-dalek {', '.join(versions)} built with this job's toolchain, config and "
          f"environment{' for ' + args.target if args.target else ''} has no AVX-512 IFMA backend and no nightly cfg")


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Keep the RUSTSEC-2026-0620 audit ignore honest (curve25519-dalek < 5.1.0).

The advisory is a scalar multiplication bug in curve25519-dalek's AVX-512
(IFMA) backend, fixed in 5.1.0. The audit step ignores it, and this check
fails CI when the reason for that ignore stops being true:

1. lockfile: a curve25519-dalek row below 5.1.0 that is not on the 4.x line
   (5.0.x selects the AVX-512 backend from target features, not only from a
   nightly compiler: bump it to 5.1.0, never accept it); or no 4.x row at all
   (the acceptance is stale: delete the ignore, and this check with it);
2. toolchain: rust-toolchain.toml's channel is not an exact stable 1.N.M, a
   workflow `toolchain:` or `RUSTUP_TOOLCHAIN`, a Dockerfile RUST_VERSION or
   a rustup `--default-toolchain` in deploy/ or scripts/ differs from it, or a
   tracked build file names a nightly or beta toolchain (`+nightly`,
   `toolchain: nightly`, `channel = "nightly..."`, `RUSTUP_TOOLCHAIN=nightly`);
3. flags: a tracked workflow, Dockerfile, .cargo/config, rust-toolchain file,
   Cargo.toml, build.rs, deploy/ or scripts/ file (tests, fixtures, comment
   lines and this script aside) that sets `curve25519_dalek_backend` to
   simd, avx512 or unstable_avx512, names `avx512ifma` or `avx512vl`, or sets
   `target-cpu=native`; and, for 4.x, RUSTC_BOOTSTRAP or a forced
   `--cfg nightly` (see the evidence below);
4. fail closed: `git ls-files` fails, or its list is blind (Cargo.lock or
   rust-toolchain.toml not in it);
5. today is after EXPIRES (decide again; do not renew by reflex).

Verified 2026-11-29 against the curve25519-dalek 4.1.3 source and by
building it on stable (the same evidence as citrate-core#1045 and citrate-compute-pool#44):

- Cargo.lock holds one curve25519-dalek, 4.1.3. Its only user is
  ed25519-dalek 2.2.0, through the citrate-chain crates (citrate-consensus,
  citrate-execution, citrate-wallet-core) at the pinned chain rev. The
  backend is chosen per build of the crate, not per user, so the users are
  not part of the check.
- In 4.1.3 every AVX-512 code path is behind cfg(nightly): the
  backend::vector::ifma module, and each spec_avx512ifma_avx512vl dispatch
  in src/backend/mod.rs and src/backend/vector/scalar_mul/*.rs. build.rs
  sets cfg(nightly) only when rustc reports the nightly channel. On x86_64
  the default backend is "simd", which without cfg(nightly) is AVX2 only.
- Built on stable 1.98.1 (citrate-core-linux-build): the default build has no
  cfg(nightly); RUSTFLAGS="--cfg nightly" alone fails with E0554 (the crate's
  #![feature] lines are refused on stable); the same flags with
  RUSTC_BOOTSTRAP=1 build, with the AVX-512 code compiled in. So a stable
  toolchain is not enough on its own: the guard also refuses RUSTC_BOOTSTRAP
  and a forced nightly cfg.
- No compatible upgrade: 5.1.0 needs ed25519-dalek 3.0 (curve25519-dalek
  ^5.0.0, a semver-major move), which the citrate-chain crates at the pinned
  rev have not made. The 4.1.3 entry leaves the lock only when citrate-chain
  moves to ed25519-dalek 3 and the pin follows (tracking issue: see
  scripts/ci/cargo-audit-policy.toml).

Comment lines are not build settings and are skipped.

Usage: check_dalek_avx512.py [--lock Cargo.lock] [--root .] [--self-test]
"""
import argparse
import json
import re
import subprocess
import sys
import tomllib
from datetime import date, timedelta
from pathlib import Path

ADVISORY = "RUSTSEC-2026-0620"
EXPIRES = date(2027, 2, 28)
FIXED = (5, 1, 0)
ALLOWED_LINE = 4

SELF = "scripts/ci/check_dalek_avx512.py"

REFUSED = [
    ("RUSTC_BOOTSTRAP", re.compile(r"RUSTC_BOOTSTRAP")),
    ("--cfg nightly", re.compile(r"""--cfg(?:\s+|=|["']\s*,\s*["'])\s*["']?nightly\b""")),
    ("curve25519_dalek_backend = simd/avx512", re.compile(
        r"""curve25519_dalek_backend\s*=\s*\\?["']?(?:simd|avx512|unstable_avx512)\b""")),
    ("an AVX-512 target feature", re.compile(r"avx512(?:ifma|vl)", re.IGNORECASE)),
    ("target-cpu=native", re.compile(r"target-cpu\s*=\s*[\"']?native")),
    ("a nightly or beta toolchain", re.compile(
        r"""\+(?:nightly|beta)\b|rust-toolchain@(?:nightly|beta)|toolchain:\s*["']?(?:nightly|beta)"""
        r"""|RUSTUP_TOOLCHAIN\s*[:=]\s*["']?(?:nightly|beta)|channel\s*=\s*["'](?:nightly|beta)""")),
]
NUMBERED = re.compile(r"^1\.\d+\.\d+$")
WORKFLOW_TOOLCHAIN = re.compile(r"""^\s*(?:toolchain|RUSTUP_TOOLCHAIN)\s*:\s*["']?([^"'\s#]+)""")
TOOLCHAIN_CHANNEL = re.compile(r"""^\s*channel\s*=\s*["']([^"']+)["']""")
MUST_SEE = ("Cargo.lock", "rust-toolchain.toml")
RUST_VERSION = re.compile(r"""\bRUST_VERSION\s*[=:]\s*["']?([^"'\s#]+)""")
DEFAULT_TOOLCHAIN = re.compile(r"""--default-toolchain[=\s]+["']?([^"'\s]+)""")
COMMENT = re.compile(r"^\s*(#|//)")


def vtuple(v: str) -> tuple[int, ...]:
    return tuple(int(p) for p in v.split("-")[0].split("+")[0].split(".")[:3])


def check_lock(lock: dict, today: date) -> list[str]:
    """Return the Cargo.lock failures (empty list = pass)."""
    pkgs = lock.get("package", [])
    versions = [p["version"] for p in pkgs if p.get("name") == "curve25519-dalek"]
    old = {v for v in versions if vtuple(v) < FIXED}
    errors = []
    if today > EXPIRES:
        errors.append(f"the {ADVISORY} ignore expired on {EXPIRES}: decide again")
    if not old:
        errors.append(
            f"no curve25519-dalek below {'.'.join(map(str, FIXED))} in Cargo.lock: "
            f"the {ADVISORY} ignore is stale, remove it and this check"
        )
        return errors
    for v in sorted(old):
        if vtuple(v)[0] != ALLOWED_LINE:
            errors.append(
                f"curve25519-dalek {v}: only the {ALLOWED_LINE}.x line is covered by the {ADVISORY} "
                f"ignore; move it to {'.'.join(map(str, FIXED))} or later"
            )
    return errors


def scanned(path: str) -> bool:
    """The build configuration this check reads: never tests, fixtures or this script."""
    p = Path(path)
    name = p.name
    if path == SELF or re.search(r"\.test\.[cm]?[jt]sx?$|_tests?\.(py|rs)$", name) or "fixtures" in p.parts:
        return False
    if path.startswith((".github/workflows/", "scripts/", "deploy/")):
        return True
    if name in ("Cargo.toml", "package.json", "build.rs", "rust-toolchain", "rust-toolchain.toml") or name.startswith("Dockerfile"):
        return True
    return p.parent.name == ".cargo" and name in ("config", "config.toml")


def check_text(path: str, text: str, channel: str | None) -> list[str]:
    """The refused build settings, and toolchains that differ from the pinned channel, in one file."""
    errors = []
    for n, line in enumerate(text.splitlines(), 1):
        if COMMENT.match(line):
            continue
        for what, rx in REFUSED:
            if rx.search(line):
                errors.append(f"{path}:{n}: {what} can compile the curve25519-dalek 4.x AVX-512 backend ({ADVISORY})")
        if Path(path).name.startswith("rust-toolchain"):
            m = TOOLCHAIN_CHANNEL.match(line)
            if m and not NUMBERED.match(m.group(1)):
                errors.append(f"{path}:{n}: channel '{m.group(1)}' is not an exact stable 1.N.M ({ADVISORY})")
            continue
        found = []
        if path.startswith(".github/workflows/"):
            m = WORKFLOW_TOOLCHAIN.match(line)
            if m:
                found.append(m.group(1))
        for rx in (RUST_VERSION, DEFAULT_TOOLCHAIN):
            found += [m.group(1) for m in rx.finditer(line)]
        for v in found:
            if v != channel:
                errors.append(f"{path}:{n}: Rust toolchain '{v}' is not rust-toolchain.toml's {channel} ({ADVISORY})")
    return errors


def pinned_channel(root: Path) -> str | None:
    try:
        ch = tomllib.loads((root / "rust-toolchain.toml").read_text(encoding="utf-8")).get("toolchain", {}).get("channel")
    except (OSError, ValueError):
        return None
    return ch if isinstance(ch, str) and NUMBERED.match(ch) else None


def tracked(root: Path) -> list[str] | None:
    """The tracked files, or None when git cannot list them (the check then fails closed)."""
    r = subprocess.run(["git", "-c", f"safe.directory={root.resolve()}", "ls-files", "-z"], cwd=root, capture_output=True)
    if r.returncode != 0:
        return None
    return [f for f in r.stdout.decode().split("\0") if f]


def check_tree(root: Path, files: list[str] | None) -> list[str]:
    if files is None:
        return [f"git ls-files failed in {root}: the build files cannot be checked ({ADVISORY})"]
    missing = [f for f in MUST_SEE if f not in files]
    if missing:
        return [f"git ls-files in {root} does not list {', '.join(missing)}: the list is blind ({ADVISORY})"]
    channel = pinned_channel(root)
    errors = [] if channel else [f"rust-toolchain.toml: channel is not an exact stable 1.N.M ({ADVISORY})"]
    for path in sorted(f for f in files if scanned(f)):
        try:
            text = (root / path).read_text(encoding="utf-8")
        except (UnicodeDecodeError, FileNotFoundError):
            continue
        errors += check_text(path, text, channel)
    return errors


def _lock(*pkgs: tuple[str, str, list[str]]) -> dict:
    return {"package": [{"name": n, "version": v, "dependencies": d} for n, v, d in pkgs]}


def self_test() -> None:
    # Dates derive from EXPIRES, so renewing the window can never leave the
    # expiry case testing a day that is no longer past it.
    ok_day = EXPIRES - timedelta(days=30)
    base = [("curve25519-dalek", "4.1.3", []), ("ed25519-dalek", "2.2.0", ["curve25519-dalek"])]
    lock_cases = [
        ("4.x accepted", _lock(*base), ok_day, 0),
        ("last day of the window", _lock(*base), EXPIRES, 0),
        ("expired", _lock(*base), EXPIRES + timedelta(days=1), 1),
        ("5.0.0 is never accepted",
         _lock(("curve25519-dalek", "5.0.0", []), ("ed25519-dalek", "3.0.0", ["curve25519-dalek"])), ok_day, 1),
        ("4.x beside 5.0.0", _lock(*base, ("curve25519-dalek", "5.0.0", [])), ok_day, 1),
        ("4.x beside 5.1.0", _lock(*base, ("curve25519-dalek", "5.1.0", [])), ok_day, 0),
        ("stale: only 5.1.0",
         _lock(("curve25519-dalek", "5.1.0", []), ("ed25519-dalek", "3.0.0", ["curve25519-dalek"])), ok_day, 1),
        ("stale: none at all", _lock(("serde", "1.0.0", [])), ok_day, 1),
    ]
    wf = ".github/workflows/x.yml"
    text_cases = [
        ("pinned toolchain", wf, '          toolchain: "1.96.0"\n', 0),
        ("aarch64 fp16 flag", ".cargo/config.toml", '[target.aarch64-unknown-linux-gnu]\nrustflags = ["-C", "target-feature=+fp16"]\n', 0),
        ("comment only", ".cargo/config.toml", "# deliberately NOT `target-cpu=native`\n", 0),
        ("serial backend", ".cargo/config.toml", "[build]\nrustflags = ['--cfg', 'curve25519_dalek_backend=\"serial\"']\n", 0),
        ("pinned toolchain file", "rust-toolchain.toml", '[toolchain]\nchannel = "1.96.0"\n', 0),
        ("deploy rustup pinned", "deploy/x/deploy.sh", "sh -s -- -y --default-toolchain 1.96.0 --profile minimal\n", 0),
        ("deploy rustup other", "deploy/x/deploy.sh", "sh -s -- -y --default-toolchain 1.97.0\n", 1),
        ("Dockerfile RUST_VERSION other", "Dockerfile", "ARG RUST_VERSION=1.95.0\n", 1),
        ("workflow other version", wf, '          toolchain: "1.99.1"\n', 1),
        ("bootstrap override", wf, "        env:\n          RUSTC_BOOTSTRAP: 1\n", 1),
        ("cfg nightly", "scripts/build.sh", 'RUSTFLAGS="--cfg nightly" cargo build\n', 1),
        ("cfg=nightly", "scripts/build.sh", "RUSTFLAGS=--cfg=nightly cargo build\n", 1),
        ("cfg nightly in config", "worker/.cargo/config.toml", '[build]\nrustflags = ["--cfg", "nightly"]\n', 1),
        ("backend simd", "scripts/build.sh", 'RUSTFLAGS=\'--cfg curve25519_dalek_backend="simd"\' cargo build\n', 1),
        ("backend simd in config", ".cargo/config.toml", "[build]\nrustflags = ['--cfg', 'curve25519_dalek_backend=\"simd\"']\n", 1),
        ("backend avx512", "Dockerfile", 'ENV RUSTFLAGS=--cfg=curve25519_dalek_backend=\\"avx512\\"\n', 1),
        ("backend unstable_avx512", "deploy/build.sh", "--cfg curve25519_dalek_backend=unstable_avx512\n", 1),
        ("avx512 features", wf, "  RUSTFLAGS: -Ctarget-feature=+avx512ifma,+avx512vl\n", 1),
        ("avx512vl alone", "build.rs", 'println!("cargo:rustc-env=X=+avx512vl");\n', 1),
        ("native cpu", "scripts/build.sh", "export RUSTFLAGS='-C target-cpu=native'\n", 1),
        ("cargo +nightly", "scripts/build.sh", "cargo +nightly build\n", 1),
        ("cargo +beta", "Dockerfile.node", "RUN cargo +beta build\n", 1),
        ("nightly toolchain action", wf, "      - uses: dtolnay/rust-toolchain@nightly\n", 1),
        ("nightly toolchain input", wf, "          toolchain: nightly\n", 2),
        ("RUSTUP_TOOLCHAIN nightly", wf, "      RUSTUP_TOOLCHAIN: nightly-2026-11-01\n", 2),
        ("floating stable", wf, "          toolchain: stable\n", 1),
        ("toolchain file nightly", "rust-toolchain.toml", '[toolchain]\nchannel = "nightly-2026-11-01"\n', 2),
        ("toolchain file stable", "rust-toolchain.toml", '[toolchain]\nchannel = "stable"\n', 1),
    ]
    scan_cases = [
        (".github/workflows/ci.yml", True), ("scripts/ci/local-ci.sh", True), ("gateway/build.rs", True),
        ("scripts/x.test.mjs", False), (SELF, False), ("release/components.json", False),
        ("src-tauri/Cargo.toml", True), ("kit/.cargo/config.toml", True), ("rust-toolchain.toml", True),
        ("src-tauri/build.rs", True), ("Dockerfile", True), ("deploy/x.sh", True),
        ("src-tauri/src/lib.rs", False), ("scripts/fixtures/x.sh", False), ("src-tauri/src/a_tests.rs", False),
    ]
    tree_cases = [
        ("git failed", None, 1),
        ("blind list", ["README.md"], 1),
        ("no rust-toolchain.toml", ["Cargo.lock", ".github/workflows/ci.yml"], 1),
    ]
    bad = []
    for name, lock, day, want in lock_cases:
        got = len(check_lock(lock, day))
        if got != want:
            bad.append(f"lock {name}: expected {want} failure(s), got {got}")
    for name, path, text, want in text_cases:
        got = len(check_text(path, text, "1.96.0"))
        if got != want:
            bad.append(f"text {name}: expected {want} failure(s), got {got}")
    for path, want in scan_cases:
        if scanned(path) != want:
            bad.append(f"scanned({path}) should be {want}")
    for name, files, want in tree_cases:
        got = len(check_tree(Path("."), files))
        if got != want:
            bad.append(f"tree {name}: expected {want} failure(s), got {got}")
    if bad:
        print("self-test FAILED:", *bad, sep="\n  ")
        sys.exit(1)
    print(f"self-test: {len(lock_cases) + len(text_cases) + len(scan_cases) + len(tree_cases)} cases pass")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--lock", default="Cargo.lock")
    ap.add_argument("--root", default=".")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()
    if args.self_test:
        self_test()
        return
    with open(args.lock, "rb") as f:
        lock = tomllib.load(f)
    root = Path(args.root)
    errors = check_lock(lock, date.today()) + check_tree(root, tracked(root))
    if errors:
        print(f"{ADVISORY} ignore check failed:", *errors, sep="\n  ")
        sys.exit(1)
    print(
        f"{ADVISORY}: curve25519-dalek < 5.1.0 only on the 4.x line, no build setting "
        f"compiles its AVX-512 backend; ignore expires {EXPIRES}"
    )


if __name__ == "__main__":
    main()

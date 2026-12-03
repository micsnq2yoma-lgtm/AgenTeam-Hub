"""Copy only tracked Rust sources into a new child; never write the audited tree.

python replay.py REPO OUTPUT_NAME TARGET_CACHE [--baseline]
Use --baseline to replace only the isolated http.rs with the base commit version.
All captures remain in memory; stdout records fixed test diagnostics only.
"""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess

BASE = "7a9979b032229f67ca61065659970731a35dd490"
parser = argparse.ArgumentParser()
parser.add_argument("repo", type=Path)
parser.add_argument("output_name")
parser.add_argument("target_cache", type=Path)
parser.add_argument("--baseline", action="store_true")
args = parser.parse_args()
root = Path(__file__).resolve().parent
out = root / args.output_name
if out.parent.resolve() != root or out.exists():
    raise SystemExit("output must be a new immediate child of probe directory")
out.mkdir()
names = subprocess.check_output(["git", "ls-files", "Cargo.toml", "Cargo.lock", "rust-toolchain.toml", "crates"], cwd=args.repo).decode().splitlines()
hashes = {}
for name in names:
    src = args.repo / name
    if not src.is_file() or src.is_symlink():
        raise SystemExit("unexpected input file type")
    hashes[name] = hashlib.sha256(src.read_bytes()).hexdigest()
    target = out / name
    target.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(src, target)
if args.baseline:
    original = subprocess.check_output(["git", "show", BASE + ":crates/hub/src/http.rs"], cwd=args.repo)
    (out / "crates/hub/src/http.rs").write_bytes(original)
shutil.copyfile(root / "l4_http_trace.rs", out / "crates/hub/tests/l4_http_trace.rs")
(out / "source-hashes.json").write_text(json.dumps(hashes, indent=2) + "\n", encoding="utf-8")
cmd = ["cargo", "test", "--locked", "--offline", "--target-dir", str(args.target_cache), "-p", "hub", "--test", "l4_http_trace"]
if args.baseline:
    cmd += ["l4_independent_trace_matrix"]
cmd += ["--", "--test-threads=1"]
result = subprocess.run(cmd, cwd=out, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, check=False)
(out / "test-output.txt").write_bytes(result.stdout)
for name, before in hashes.items():
    if hashlib.sha256((args.repo / name).read_bytes()).hexdigest() != before:
        raise SystemExit("audited source changed during probe")
print(result.stdout.decode(errors="replace"))
print("baseline_expected_failure=" + str(args.baseline))
print("exit_code=" + str(result.returncode))
if args.baseline:
    accepted = (result.returncode != 0
        and b"synthetic request data reached logs" in result.stdout
        and b"test result: FAILED. 0 passed; 1 failed;" in result.stdout)
else:
    accepted = result.returncode == 0 and b"test result: ok. 2 passed; 0 failed;" in result.stdout
raise SystemExit(0 if accepted else 1)

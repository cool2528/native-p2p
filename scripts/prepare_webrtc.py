"""Fetch pinned sources for the opt-in WebRTC SDK. Never fetch a second libjuice."""
import argparse
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "build-deps" / "libdatachannel"
REPO = "https://github.com/paullouisageneau/libdatachannel.git"
TAG = "v0.25.0"
COMMIT = "af4d275e6a61ba3da7ed83dec8d2edb63f51a2bc"


def check_source():
    head = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=SOURCE, text=True).strip()
    if head != COMMIT:
        raise SystemExit(f"Expected libdatachannel {COMMIT} in {SOURCE}, found {head}")
    if subprocess.check_output(["git", "status", "--porcelain", "--ignore-submodules=none"], cwd=SOURCE):
        raise SystemExit(f"Unexpected local changes in {SOURCE} or its dependencies")


def prepare(sdk_only):
    if not SOURCE.exists():
        SOURCE.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run(["git", "clone", "--depth", "1", "--branch", TAG, REPO, str(SOURCE)], check=True)
    check_source()
    # Gitlinks in the pinned parent select the exact submodule revisions.
    deps = ["deps/plog", "deps/usrsctp"]
    if not sdk_only:
        deps.append("deps/json")
    subprocess.run(["git", "submodule", "update", "--init", "--depth", "1", "--", *deps],
                   cwd=SOURCE, check=True)
    print(f"libdatachannel {TAG} ({COMMIT}) ready in {SOURCE}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sdk-only", action="store_true", help="Skip the test peer's JSON dependency")
    prepare(parser.parse_args().sdk_only)

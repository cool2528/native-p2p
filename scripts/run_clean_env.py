"""Windows build helper: deduplicate inherited environment names by case.

Some launchers provide both NO_PROXY and no_proxy. Older MSBuild tasks reject
that environment before starting cl.exe. This changes only this child process.
"""
import os
import subprocess
import sys

if len(sys.argv) < 2:
    raise SystemExit("usage: run_clean_env.py PROGRAM [ARG ...]")
env = {}
for name, value in os.environ.items():
    env[name.upper() if os.name == "nt" else name] = value
raise SystemExit(subprocess.run(sys.argv[1:], env=env, stdin=None, stdout=None, stderr=None).returncode)

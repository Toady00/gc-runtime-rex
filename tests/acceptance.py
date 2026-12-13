"""Offline gc wire checks and optional single-test overlay for the real poller."""

import argparse
import json
import os
from pathlib import Path
import shlex
import shutil
import socket
import subprocess
import sys
import tempfile
import time


HERE = Path(__file__).resolve().parent
PACK = HERE.parent / "assets/gc-runtime-rex"


def run(argv, cwd, env):
    start = time.monotonic()
    try:
        subprocess.run(argv, cwd=cwd, env=env, check=True)
    finally:
        print(f"{argv[0]} {argv[1]}: {time.monotonic() - start:.2f}s", flush=True)


def fixture(root, gc, queue):
    fake = root / "rex"
    fake.write_text(f"#!{sys.executable} -B\n" + (HERE / "fake_rex.py").read_text().split("\n", 1)[1])
    fake.chmod(0o700)
    # The fake reports process liveness. No sleep process should outlive the test.
    (root / "sleep").symlink_to(shutil.which("true"))
    state = {"blocks": {}, "new_block": {"screen": "❯ "}}
    if not queue:
        state["pipe_kind"] = "probe"
    (root / "backend.json").write_text(json.dumps(state))
    return dict(HOME=str(root), GC_HOME=str(root / "home"), GC_EXEC_STATE_DIR=str(root / "state"),
                GC_REX_BIN=str(fake), GC_REX_SOCKET=str(root / "s"), REX_AUTOSTART="0", GC_BIN=str(gc),
                PATH=f"{gc.parent}:{Path(sys.executable).parent}:/usr/bin:/bin:/usr/sbin:/sbin")


def queue_test(source, root, env):
    # Keep Go's caches and toolchain, but run the pack with a private socket
    # even if gc's test environment filters inherited variables.
    wrapper = root / "runtime"
    wrapper.write_text('''#!/bin/sh
set -eu
cd "${0%/*}"
printf '%s %s %s\\n' "$1" "${2-}" "${3-}" >> ops
if [ "$1" = protocol ] && [ -f fail-protocol ]; then exit 1; fi
if [ "${3-}" = GC_INSTANCE_TOKEN ] && [ -f "fail-$1" ]; then exit 1; fi
exec env -i ''' + shlex.join([f"{k}={v}" for k, v in env.items()]) +
                       ' GC_EXEC_CITY_PATH="$GC_EXEC_CITY_PATH" ' + shlex.quote(str(PACK)) + ' "$@"\n')
    wrapper.chmod(0o700)
    overlay = root / "overlay.json"
    overlay.write_text(json.dumps({"Replace": {str(source / "cmd/gc/rex_pack_test.go"): str(HERE / "queue_test.go.txt")}}))
    tools = {k: v for k, v in os.environ.items() if not k.startswith(("GC_", "BEADS_", "REX_", "BD_"))}
    tools.update(REX_AUTOSTART="0", REX_TEST_DIR=str(root), GOPROXY="off", GC_BEADS="file",
                 GC_HOME=env["GC_HOME"], GC_BIN=env["GC_BIN"], PATH=env["PATH"] + ":" + tools["PATH"])
    run(["go", "test", "-p=2", "-overlay", str(overlay), "-count=1", "-run", "^TestRexPackQueue$", "-v", "./cmd/gc"],
        source, tools)


def main():
    args = argparse.ArgumentParser(description=__doc__)
    args.add_argument("--gc", type=Path, required=True, help="gc executable")
    args.add_argument("--source", type=Path, help="matching gc source tree for the queue test")
    args.add_argument("--queue-only", action="store_true")
    opts = args.parse_args()
    if opts.queue_only and not opts.source:
        args.error("--queue-only requires --source")
    gc = opts.gc.resolve(strict=True)
    actions = [] if opts.queue_only else ["check", "conformance"]
    if opts.source:
        actions.append("queue")
    for action in actions:
        with tempfile.TemporaryDirectory(prefix="rex-") as tmp, socket.socket(socket.AF_UNIX) as listener:
            root = Path(tmp).resolve()
            listener.bind(str(root / "s"))
            env = fixture(root, gc, action == "queue")
            if action == "queue":
                queue_test(opts.source.resolve(strict=True), root, env)
            else:
                run([str(gc), "runtime", action, str(PACK)], root, env)


if __name__ == "__main__":
    main()

"""Import every terraform Lambda handler inside the built image.

Stdlib only and no ``src`` import: it runs on the host (``list``) and inside
the container as the non-root Lambda user (``import``). The GitHub JIT
functions have no readiness hook, so this is their only pre-push guard.
"""

from __future__ import annotations

import argparse
import importlib
import os
import re
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

_COMMAND_RE = re.compile(r'\bcommand\s*=\s*\[\s*"([^"]+)"\s*,?\s*\]')
_DEFAULT_TF_DIR = Path(__file__).resolve().parents[1] / "infrastructure" / "terraform"


def handlers_from_terraform(tf_dir: Path) -> list[str]:
    found: set[str] = set()
    for tf in Path(tf_dir).glob("*.tf"):
        found.update(_COMMAND_RE.findall(tf.read_text()))
    return sorted(found)


def import_handlers(handlers: list[str]) -> list[tuple[str, str]]:
    failures: list[tuple[str, str]] = []
    for handler in handlers:
        module_name, _, attr = handler.rpartition(".")
        try:
            module = importlib.import_module(module_name)
            if not callable(getattr(module, attr)):
                raise TypeError(f"{attr} is not callable")
        except Exception as exc:  # noqa: BLE001 - every failure mode is a smoke failure
            failures.append((handler, f"{type(exc).__name__}: {exc}"))
    return failures


def _run_import(expect_python: str, handlers: list[str]) -> int:
    failures = import_handlers(handlers)
    failed = dict(failures)
    for handler in handlers:
        if handler in failed:
            print(f"FAIL {handler} {failed[handler]}")
        else:
            print(f"OK  {handler}")
    version = sys.version_info
    uid = os.getuid()
    print(f"python={version[0]}.{version[1]}.{version[2]} uid={uid} failures={len(failures)}")
    problems = []
    if not handlers:
        problems.append("no handlers given")
    if uid == 0:
        problems.append("running as root; the Lambda user is non-root")
    if f"{version[0]}.{version[1]}" != expect_python:
        problems.append(f"python {version[0]}.{version[1]} != expected {expect_python}")
    for problem in problems:
        print(f"ERROR {problem}", file=sys.stderr)
    return 1 if failures or problems else 0


def run_image(image: str) -> None:
    """Send only this script over stdin. Never mount the checkout or pass host credentials."""
    handlers = handlers_from_terraform(_DEFAULT_TF_DIR)
    with TemporaryDirectory() as tmp:
        cidfile = Path(tmp) / "container.id"
        try:
            subprocess.run(
                [
                    "docker", "run", "--rm", "--cidfile", str(cidfile), "--pull=never", "--platform", "linux/amd64",
                    "--network=none", "--user", "993:993", "--entrypoint", "python",
                    "-e", "AWS_EC2_METADATA_DISABLED=true", "-e", "AWS_DEFAULT_REGION=us-east-1",
                    "-i", "--", image, "-", "import", "--expect-python", "3.15", "--", *handlers,
                ],
                input=Path(__file__).read_bytes(),
                check=True,
                timeout=120,
            )
        except subprocess.TimeoutExpired:
            # The client has stopped but the daemon may still be running the container.
            cid = cidfile.read_bytes().strip() if cidfile.is_file() else b""
            if re.fullmatch(rb"[a-f0-9]{64}", cid):
                subprocess.run(["docker", "rm", "--force", cid.decode("ascii")], timeout=15, check=False)
            raise


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("run", help="smoke test a local image").add_argument("image")
    p_list = sub.add_parser("list", help="print every terraform handler, one per line")
    p_list.add_argument("--tf-dir", type=Path, default=_DEFAULT_TF_DIR)
    p_imp = sub.add_parser("import", help="import each handler; run inside the image")
    p_imp.add_argument("--expect-python", required=True)
    p_imp.add_argument("handlers", nargs="*")
    args = parser.parse_args(argv)
    if args.cmd == "run":
        run_image(args.image)
        return 0
    if args.cmd == "list":
        for handler in handlers_from_terraform(args.tf_dir):
            print(handler)
        return 0
    return _run_import(args.expect_python, args.handlers)


if __name__ == "__main__":
    sys.exit(main())

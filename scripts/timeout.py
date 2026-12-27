"""Bound a foreground Make command and clean up its process group on cancellation."""

import os
import signal
import subprocess
import sys
import time


def stop_group(process):
    # Keep our child unreaped until both signals are sent. Its PID cannot be
    # recycled even if it exits before its children finish shutting down.
    try:
        if os.getpgid(process.pid) != process.pid or os.getsid(process.pid) != process.pid:
            raise RuntimeError("Refusing to signal a group outside the command's session")
        os.killpg(process.pid, signal.SIGTERM)
        time.sleep(1)
        # macOS hides the group ID of a zombie leader. The unreaped PID
        # still reserves this verified group ID during the grace period.
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    process.wait(timeout=5)


def main():
    seconds = int(sys.argv[1])
    process = None
    cancelled = None

    def interrupt(signum, frame):
        nonlocal cancelled
        if cancelled is None:
            cancelled = 128 + signum
            if process is not None and process.returncode is None:
                raise InterruptedError

    for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        signal.signal(sig, interrupt)
    try:
        process = subprocess.Popen(sys.argv[2:], start_new_session=True)
        if cancelled is None:
            code = process.wait(timeout=seconds)
            return cancelled or (code if code >= 0 else 128 - code)
    except subprocess.TimeoutExpired:
        cancelled = 124
        print(f"Timed out after {sys.argv[1]} seconds: {sys.argv[2]}", file=sys.stderr)
    except InterruptedError:
        if cancelled is None:
            raise
    stop_group(process)
    return cancelled


if __name__ == "__main__":
    sys.exit(main())

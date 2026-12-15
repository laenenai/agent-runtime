"""Persistent Python kernel for envd.

envd writes one cell per frame: the byte length of the code, a newline, then
the code itself. The kernel runs every cell with `exec` against one globals
dict, so variables and imports survive between calls, and prints any traceback
to stderr.

After a cell it writes the sentinel "\x00END:<cell>:<status>\n" to both
stdout and stderr. The sentinel is how envd knows the cell finished: it streams
both pipes until it has seen the marker on each, and strips it. A status of 0
means the cell succeeded; 1 means it raised.
"""

import sys
import traceback


def _read_exact(stream, size):
    parts = []
    remaining = size
    while remaining > 0:
        chunk = stream.read(remaining)
        if not chunk:
            return None
        parts.append(chunk)
        remaining -= len(chunk)
    return b"".join(parts)


def main():
    # A fresh module namespace, as if the cell had been run as __main__.
    # __builtins__ is added by exec on first use.
    globals_ = {"__name__": "__main__"}
    cells = 0
    stdin = sys.stdin.buffer
    while True:
        line = stdin.readline()
        if not line:
            return
        try:
            size = int(line.strip())
        except ValueError:
            return
        code = _read_exact(stdin, size)
        if code is None:
            return

        cells += 1
        status = 0
        try:
            exec(compile(code, "<cell>", "exec"), globals_)
        except BaseException:
            status = 1
            traceback.print_exc()

        sys.stdout.flush()
        sys.stderr.flush()
        sentinel = "\x00END:%d:%d\n" % (cells, status)
        sys.stdout.write(sentinel)
        sys.stdout.flush()
        sys.stderr.write(sentinel)
        sys.stderr.flush()


main()

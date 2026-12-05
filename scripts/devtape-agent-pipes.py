#!/usr/bin/env python3
"""Archive redirected agent output without inserting a PTY into its protocol."""

import codecs
import json
import os
import signal
import subprocess
import sys
import threading
import time
import uuid


MAX_STREAM_BYTES = 2 * 1024 * 1024


def collect(stream, fd, channel, started, events):
    decoder = codecs.getincrementaldecoder("utf-8")("replace")
    remaining = MAX_STREAM_BYTES
    dropped = 0
    with stream:
        while chunk := stream.read1(16 * 1024):
            when = time.monotonic() - started
            captured = chunk[:remaining]
            remaining -= len(captured)
            dropped += len(chunk) - len(captured)
            if captured:
                events.append((when, channel, decoder.decode(captured)))
            try:
                pending = memoryview(chunk)
                while pending:
                    pending = pending[os.write(fd, pending):]
            except BrokenPipeError:
                # Close our read end so the command sees the closed downstream pipe.
                break
        tail = decoder.decode(b"", final=True)
        if tail:
            events.append((time.monotonic() - started, channel, tail))
    if dropped:
        events.append((time.monotonic() - started, "m", f"{channel}: {dropped} output bytes omitted"))


def main():
    devtape, db, archive, agent, *command = sys.argv[1:]
    started = time.monotonic()
    timestamp = int(time.time())
    events = []
    child = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE)

    # Ctrl-C reaches both processes in the same foreground group. Let the child
    # handle it and finish writing the tape after its output pipes close.
    signal.signal(signal.SIGINT, lambda *_: None)
    signal.signal(signal.SIGTERM, lambda *_: child.terminate() if child.poll() is None else None)
    readers = [
        threading.Thread(target=collect, args=(stream, fd, channel, started, events))
        for stream, fd, channel in ((child.stdout, 1, "o"), (child.stderr, 2, "e"))
    ]
    for reader in readers:
        reader.start()
    status = child.wait()
    for reader in readers:
        reader.join()
    status = status if status >= 0 else 128 - status

    # Keep raw output in memory until DevTape's importer has scrubbed it.
    header = {"version": 2, "timestamp": timestamp, "command": agent, "env": {"SHELL": agent}}
    capture = [header, *sorted(events, key=lambda event: event[0]), (time.monotonic() - started, "x", status)]
    cast = "\n".join(json.dumps(record) for record in capture)
    result = subprocess.run(
        [devtape, "import", "/dev/stdin", "--format", "asciicast", "--session-id",
         f"{agent}-{uuid.uuid4().hex}", "--db", db, "--out", archive],
        input=cast.encode(),
        stdout=subprocess.DEVNULL,
        check=False,
    )
    if result.returncode:
        print(f"DevTape: could not archive {agent} output", file=sys.stderr)
    return status


if __name__ == "__main__":
    sys.exit(main())

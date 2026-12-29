#!/usr/bin/env python3
"""Fail closed on unsafe metadata in the final Debian data archive (stdin)."""

import sys
import tarfile


def main():
    count = 0
    with tarfile.open(fileobj=sys.stdin.buffer, mode="r|") as archive:
        for member in archive:
            if (
                not (member.isdir() or member.isfile())
                or member.uid != 0
                or member.gid != 0
                or (member.isdir() and member.mode != 0o755)
                or (member.isfile() and member.mode not in (0o644, 0o755))
            ):
                # repr prevents embedded archive names from forging log lines.
                print(f"Unsafe Debian data entry: {member.name!r}", file=sys.stderr)
                return 1
            count += 1
    if count == 0:
        print("Empty Debian data archive", file=sys.stderr)
        return 1
    print(f"Debian data custody verified: {count} entries")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, tarfile.TarError) as error:
        print(f"Invalid Debian data archive: {type(error).__name__}", file=sys.stderr)
        sys.exit(1)

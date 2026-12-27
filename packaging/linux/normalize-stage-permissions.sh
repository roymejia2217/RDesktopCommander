#!/bin/sh
# Normalize staging only: nFPM preserves source file and directory modes.
# No root operation; never follow symbolic links or special files.
set -eu
test "$#" -gt 0
for tree do
    test -d "$tree"
    test ! -L "$tree"
    test -z "$(find "$tree" -xdev ! -type d ! -type f -print -quit)"
    find "$tree" -xdev \( -type d -o -type f \) -exec chmod go-w {} +
    test -z "$(find "$tree" -xdev -perm /022 -print -quit)"
done

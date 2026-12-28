#!/bin/sh
# Normalize public package staging only: nFPM preserves source modes.
# A restrictive build umask must not deny the desktop or provider account
# access to installed code. Credentials are never staged in these trees.
# Do not follow symbolic links or special files.
set -eu
test "$#" -gt 0
for tree do
    test -d "$tree"
    test ! -L "$tree"
    test -z "$(find "$tree" -xdev ! -type d ! -type f -print -quit)"
    find "$tree" -xdev -type d -exec chmod 0755 {} +
    find "$tree" -xdev -type f -perm /111 -exec chmod 0755 {} +
    find "$tree" -xdev -type f ! -perm /111 -exec chmod 0644 {} +
    test -z "$(find "$tree" -xdev \( -type d ! -perm 0755 -o -type f ! -perm 0644 ! -perm 0755 \) -print -quit)"
done

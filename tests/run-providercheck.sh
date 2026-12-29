#!/usr/bin/env bash
# Bootstrap and event delivery checks; intentionally compile without libsel4 or Linux headers.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
mkdir -p "$root/build/provider-check"
gcc -O2 -Wall -Wextra -Werror -I"$root/include" "$root/tests/provider-table.c" \
    -o "$root/build/provider-check/provider-table"
"$root/build/provider-check/provider-table" "$@"
if command -v aarch64-linux-gnu-gcc >/dev/null; then
    aarch64-linux-gnu-gcc -Wall -Wextra -Werror -I"$root/include" \
        -c "$root/tests/provider-table.c" -o "$root/build/provider-check/table-aarch64.o"
fi
gcc -O2 -Wall -Wextra -Werror -I"$root/include" "$root/tests/provider-events.c" \
    -o "$root/build/provider-check/provider-events"
"$root/build/provider-check/provider-events"
# The user-run loop, with its x86_64 register layout.
if [ "$(uname -m)" = x86_64 ]; then
    gcc -O2 -Wall -Wextra -Werror -I"$root/include" "$root/tests/provider-user.c" \
        -o "$root/build/provider-check/provider-user"
    "$root/build/provider-check/provider-user"
fi

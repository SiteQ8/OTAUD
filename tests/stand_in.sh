#!/usr/bin/env bash
# Runs OTAUD against a pump station that does not exist. The small scripts in stand_in/ answer in its place,
# and nothing is sent to any network. The sample on the page and in the README comes from here.

HERE_TESTS="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../otaud.sh
source "$HERE_TESTS/../otaud.sh"
PATH="$HERE_TESTS/stand_in:$PATH"

# in place of the one function that opens a connection by itself
try_port() {
    echo "try_port $2" >> "${STAND_IN_CALLS:-/dev/null}"
    [[ " 22 23 80 502 1883 5900 " == *" $2 "* ]]
}
sleep() { :; }

main "$@"

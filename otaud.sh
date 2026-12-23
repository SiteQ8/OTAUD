#!/usr/bin/env bash
# OTAUD checks a device of a plant from the network and writes down what it finds and what to do about it.
# Use it only on systems that you own or have written permission to test.
# By Ali AlEnezi, under the MIT licence. https://github.com/SiteQ8/OTAUD

set -uo pipefail

VERSION="1.0.0"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPORTS="${OTAUD_REPORTS:-$HERE/reports}"
PYTHON="$HERE/python"

TARGET=""
SCAN="full"
OUTPUT="html"
STANDARD="iec62443"
THREADS=10
VERBOSE=0
DRY_RUN=0
PASSWORDS=0
LOG=""
PART=""

FULL=(network_scan protocol_audit config_audit plc_check scada_audit iot_scan firmware_check compliance)
QUICK=(network_scan protocol_audit iot_scan)

declare -A WHAT=(
    [network_scan]="Which devices answer, on which ports, and who made them"
    [protocol_audit]="Ten industrial protocols: which of them answer, and what that means"
    [config_audit]="Web pages, SNMP, Telnet, SSH, FTP, time, DNS and TLS"
    [plc_check]="Controllers, operator screens and serial gateways that can be reached"
    [scada_audit]="SCADA servers, databases, historians and remote access"
    [iot_scan]="Cameras, printers, hubs, message brokers and where they update from"
    [firmware_check]="Versions that are given away, old ones, and debug ports"
    [compliance]="Six measurements, and what a standard asks you to check by hand"
)

if [[ -t 1 ]]; then
    RED=$'\e[31m' YELLOW=$'\e[33m' BOLD=$'\e[1m' DIM=$'\e[2m' OFF=$'\e[0m'
else
    RED="" YELLOW="" BOLD="" DIM="" OFF=""
fi

# ---------- what every module writes with ----------

# On a terminal a line ends at a word, before the edge. In a file or a pipe each line stays whole.
WIDTH=0
if [[ -t 1 ]]; then { WIDTH="$(stty size 2> /dev/null <&3 | cut -d ' ' -f 2)"; } 3>&1; WIDTH="${WIDTH:-80}"; fi
fit() {
    local indent="$1" text="$2"
    if [[ $((WIDTH - indent)) -lt 20 ]]; then printf '%s\n' "$text"; return; fi
    fold -s -w "$((WIDTH - indent))" <<< "$text" | sed -e 's/ *$//' -e "2,\$ s/^/$(printf '%*s' "$indent" '')/"
}

note()  { fit 0 "$*"; }
debug() { [[ $VERBOSE -eq 1 ]] && printf '%s%s%s\n' "$DIM" "$*" "$OFF"; return 0; }
fail()  { printf 'otaud: %s\n' "$*" >&2; exit 1; }

# a heading, which also names the part of the report that the findings after it go into
part()  { PART="$1"; printf '\n%s%s%s\n' "$BOLD" "$1" "$OFF"; }

# What a device sends is printed and saved without control characters, and not all of it.
clean() { sed $'s/\e\\[[0-9;]*[A-Za-z]//g' | tr -cd '[:print:]\n' | cut -c "1-${1:-120}"; }

# finding LEVEL TEXT [WHAT TO DO]
# The levels are critical, warning, info, and hand for what nobody can see from the network.
finding() {
    local colour="" word="$1"
    case "$1" in
        critical) colour="$RED" ;;
        warning)  colour="$YELLOW" ;;
        hand)     word="by hand" ;;
    esac
    printf '  %s%-9s%s %s\n' "$colour" "$word" "$OFF" "$(fit 12 "$2")"
    [[ -n "${3:-}" ]] && printf '            %s%s%s\n' "$DIM" "$(fit 12 "$3")" "$OFF"
    [[ -n "$LOG" ]] && printf '%s\t%s\t%s\t%s\n' "$1" "$PART" "${2//$'\t'/ }" "${3:-}" >> "$LOG"
    return 0
}

# Two modules can come across the same thing. The one that comes first reports it.
declare -A SAID
once() { [[ -z "${SAID[$1]:-}" ]] && SAID[$1]=yes; }

# ---------- how every module asks ----------

have() { command -v "$1" > /dev/null 2>&1; }

# Opens a connection and closes it without sending a byte. Two seconds, because a firewall may never answer.
# shellcheck disable=SC2016
try_port() { timeout 2 bash -c 'exec 3<> "/dev/tcp/$0/$1"' "$1" "$2" 2> /dev/null; }

# Each port is tried once in a run, and every module after that remembers the answer.
declare -A SEEN
port_open() {
    local key="$1:$2"
    if [[ -z "${SEEN[$key]:-}" ]]; then
        debug "  trying $key"
        if try_port "$1" "$2"; then SEEN[$key]=yes; else SEEN[$key]=no; fi
    fi
    [[ "${SEEN[$key]}" == yes ]]
}

# What a service says when somebody connects, without asking it anything
greeting() { timeout 3 nc -w 2 "$1" "$2" < /dev/null 2> /dev/null | head -1 | clean; }

address() { case "$2" in 443|4443|8443) echo "https://$1:$2" ;; *) echo "http://$1:$2" ;; esac; }

# Fills HEAD and PAGE with what a web server answers on a port. Each page is read once in a run.
declare -A HEADS PAGES
HEAD=""
PAGE=""
fetch() {
    local key="$1:$2"
    if [[ -z "${HEADS[$key]+read}" ]]; then
        HEADS[$key]="$(curl -skI --max-time 5 "$(address "$1" "$2")/" 2> /dev/null | tr -d '\r\0')"
        PAGES[$key]="$(curl -sk --max-time 5 "$(address "$1" "$2")/" 2> /dev/null | head -c 20000 | tr -d '\0')"
    fi
    HEAD="${HEADS[$key]}"
    PAGE="${PAGES[$key]}"
}
header() { sed -n "s/^$1: *//Ip" <<< "$HEAD" | head -1 | clean; }

# its words with commas between them
listed() { local all; all="$(printf '%s, ' "$@")"; printf '%s' "${all%, }"; }

# The number a web address answers with, 000 when it does not. More curl options can follow.
status() { local url="$1"; shift; curl -sk -o /dev/null -w '%{http_code}' --max-time 3 "$@" "$url" 2> /dev/null; }

# nmap with one question at a time and a pause before the next. It keeps the pause for each device alone, so one device is finished before the next.
scan() { have nmap && nmap -n -Pn --max-hostgroup 1 --max-parallelism 1 --max-retries 1 --scan-delay 150ms "$@" 2> /dev/null; }
udp_open() { grep -Eq '^[0-9]+/udp +open ' <<< "$(scan -sU -p "$2" "$1")"; }
script_lines() { sed -n 's/^|[_ ]*//p' | grep -v ': *$' | clean 160 | head -20; }

# ---------- running the modules ----------

run_module() {
    local module="$1"
    [[ -n "${WHAT[$module]:-}" ]] || fail "there is no module called $module. They are: ${FULL[*]}"
    if [[ $DRY_RUN -eq 1 ]]; then
        printf '  %-15s %s\n' "$module" "${WHAT[$module]}"
        return
    fi
    # shellcheck source=/dev/null
    source "$HERE/modules/$module.sh"
    "run_$module" "$TARGET"
}

begin() {
    note "OTAUD $VERSION"
    note "Use it only on systems that you own or have written permission to test."
    note "Even a gentle check can stop a controller, so tell the control room before you start."
    if [[ $DRY_RUN -eq 1 ]]; then
        note ""
        note "Dry run. Nothing is sent to $TARGET. These modules would run:"
        return
    fi
    mkdir -p "$REPORTS" || fail "cannot write to $REPORTS"
    LOG="$REPORTS/otaud_$(date +%Y%m%d_%H%M%S).log"
    : > "$LOG" || fail "cannot write to $LOG"
    local missing=() tool
    for tool in nmap curl nc openssl snmpwalk dig python3; do have "$tool" || missing+=("$tool"); done
    have nmap || have ping || missing+=(ping)
    if [[ ${#missing[@]} -gt 0 ]]; then
        note "Not installed here, so what needs them is left out: ${missing[*]}"
    fi
}

report() {
    local file="${LOG%.log}" critical warnings hand
    critical="$(grep -c $'^critical\t' "$LOG")"
    warnings="$(grep -c $'^warning\t' "$LOG")"
    hand="$(grep -c $'^hand\t' "$LOG")"
    printf '\n%s critical, %s %s and %s to check by hand.\n' "$critical" "$warnings" "$([[ $warnings -eq 1 ]] && echo warning || echo warnings)" "$hand"
    if have python3; then
        local asked=()
        if grep -q ', by hand' "$LOG"; then asked=(--standard "$STANDARD"); fi
        python3 "$PYTHON/report_gen.py" --log "$LOG" --target "$TARGET" --format "$OUTPUT" --output "$file.$OUTPUT" "${asked[@]}"
    else
        note "The findings are in $LOG. The report needs python3."
    fi
}

run() {
    [[ "$TARGET" =~ ^[A-Za-z0-9][A-Za-z0-9._:-]*(/[0-9]{1,2})?$ ]] || fail "give one address with -t, for example -t 203.0.113.45"
    if [[ "$TARGET" == */* && "$SCAN" != "module:network_scan" ]]; then
        fail "a range goes only with -m network_scan. Every other check takes one device at a time."
    fi
    begin
    local module
    case "$SCAN" in
        full)       for module in "${FULL[@]}"; do run_module "$module"; done ;;
        quick)      for module in "${QUICK[@]}"; do run_module "$module"; done ;;
        compliance) run_module compliance ;;
        module:*)   run_module "${SCAN#module:}" ;;
        *)          fail "there is no scan called $SCAN. Use full, quick or compliance." ;;
    esac
    [[ $DRY_RUN -eq 1 ]] || report
}

menu() {
    local choice i
    while true; do
        note ""
        for i in "${!FULL[@]}"; do printf '  %s  %-15s %s\n' "$((i + 1))" "${FULL[$i]}" "${WHAT[${FULL[$i]}]}"; done
        note "  9  everything above"
        note "  0  leave"
        read -rp "Which one? " choice || return 0
        case "$choice" in
            0)     return 0 ;;
            [1-8]) SCAN="module:${FULL[$((choice - 1))]}" ;;
            9)     SCAN="full" ;;
            *)     continue ;;
        esac
        read -rp "Which address? " TARGET || return 0
        if [[ "$SCAN" == full || "$SCAN" == module:compliance ]]; then
            read -rp "Which standard, iec62443, nist80082, nerccip, iso27001 or all? [$STANDARD] " choice
            STANDARD="${choice:-$STANDARD}"
        fi
        (run)
    done
}

usage() {
    cat << EOF
OTAUD $VERSION, checks a device of a plant from the network and writes a report.
Use it only on systems that you own or have written permission to test.

  ./otaud.sh -t 203.0.113.0/24 -m network_scan     list the devices of a network
  ./otaud.sh -t 203.0.113.45                       run every module on one device
  ./otaud.sh -t 203.0.113.45 -n                    say what would run, and send nothing
  ./otaud.sh -i                                    choose from a menu

  -t, --target ADDRESS    one device, or a range together with -m network_scan
  -s, --scan TYPE         full, quick (network, protocols, IoT) or compliance. The default is full.
  -m, --module NAME       one module only
  -c, --compliance NAME   iec62443, nist80082, nerccip, iso27001 or all. The default is iec62443.
  -p, --passwords         also try the passwords that devices are shipped with. It can lock an account.
  -o, --output FORMAT     html, json or txt. The default is html.
  -T, --threads N         pings at one time when nmap is not installed. The default is 10.
  -n, --dry-run           say what would run, and send nothing
  -v, --verbose           name each port as it is tried
  -i, --interactive       choose from a menu
  -h, --help              this text
  -V, --version           the version

The modules:
EOF
    local module
    for module in "${FULL[@]}"; do printf '  %-15s %s\n' "$module" "${WHAT[$module]}"; done
}

main() {
    local interactive=0
    while [[ $# -gt 0 ]]; do
        case "$1" in
            -t|--target|-s|--scan|-m|--module|-o|--output|-c|--compliance|-T|--threads)
                [[ $# -ge 2 ]] || fail "$1 needs a value" ;;&
            -t|--target)      TARGET="$2"; shift 2 ;;
            -s|--scan)        SCAN="$2"; shift 2 ;;
            -m|--module)      SCAN="module:$2"; shift 2 ;;
            -o|--output)      OUTPUT="$2"; shift 2 ;;
            -c|--compliance)  STANDARD="$2"; shift 2 ;;
            -T|--threads)     THREADS="$2"; shift 2 ;;
            -p|--passwords)   PASSWORDS=1; shift ;;
            -v|--verbose)     VERBOSE=1; shift ;;
            -n|--dry-run)     DRY_RUN=1; shift ;;
            -i|--interactive) interactive=1; shift ;;
            -h|--help)        usage; return 0 ;;
            -V|--version)     note "OTAUD $VERSION"; return 0 ;;
            *)                fail "there is no option $1. See ./otaud.sh --help" ;;
        esac
    done
    [[ "$OUTPUT" =~ ^(html|json|txt)$ ]] || fail "the output is html, json or txt"
    [[ "$STANDARD" =~ ^(iec62443|nist80082|nerccip|iso27001|all)$ ]] || fail "the standard is iec62443, nist80082, nerccip, iso27001 or all"
    [[ "$THREADS" =~ ^[1-9][0-9]?$ ]] || fail "threads is a number from 1 to 99"
    if [[ $interactive -eq 1 ]]; then menu; else run; fi
}

# The tests read this file for its functions, so it starts only when it is called by name.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then main "$@"; fi

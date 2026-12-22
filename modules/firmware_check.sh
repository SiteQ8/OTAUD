#!/usr/bin/env bash
# Versions that are given away, old ones, and debug ports.

run_firmware_check() {
    local target="$1"
    VERSIONS=""
    part "Versions and debug ports"
    versions "$target"
    old_versions
    debug_ports "$target"
    network_start "$target"
}

seen_version() {
    VERSIONS+="$2"$'\n'
    once "$2" && finding info "$1: $2"
}

versions() {
    local target="$1" port path text line
    for port in 80 443 8080 8443; do
        port_open "$target" "$port" || continue
        fetch "$target" "$port"
        for line in Server X-Powered-By; do
            text="$(header "$line")"
            [[ -n "$text" ]] && seen_version "The page on port $port sends $line" "$text"
        done
        while read -r text; do
            [[ -n "$text" ]] && seen_version "The page on port $port shows" "$text"
        done < <(grep -oiE '\b(firmware|version|fw|sw|rev)[: ]*v?[0-9]+\.[0-9]+[.0-9]*' <<< "$PAGE" | sort -u | head -5 | clean)
        for path in /api/version /api/system/info /api/v1/status /system/info /info.json /api/info; do
            text="$(curl -sk --max-time 3 "$(address "$target" "$port")$path" 2> /dev/null | head -c 2000 | clean)"
            grep -qiE 'version|firmware|model' <<< "$text" && seen_version "$path on port $port says" "$text"
        done
        break
    done
    if have snmpwalk; then
        text="$(timeout 5 snmpwalk -v2c -c public "$target" 1.3.6.1.2.1.1.1.0 2> /dev/null | head -1 | sed 's/.*STRING: //' | clean)"
        [[ -n "$text" ]] && seen_version "SNMP says" "$text"
    fi
    if port_open "$target" 22; then
        text="$(greeting "$target" 22)"
        [[ -n "$text" ]] && seen_version "SSH says" "$text"
    fi
    return 0
}

# A version that the maker of the software no longer updates. Which holes are in it is a question for the vendor of the device.
old_versions() {
    local entry line
    for entry in 'OpenSSH_[1-6]\.:OpenSSH' 'Apache/(1|2\.[0-2])\.:Apache' 'nginx/(0|1\.[0-9])\.:nginx' 'dropbear_(0\.|201[0-8]):Dropbear' 'IIS/[5-8]\.:IIS'; do
        line="$(grep -oiE "${entry%:*}[0-9a-z.]*" <<< "$VERSIONS" | head -1)"
        [[ -n "$line" ]] && once "old ${entry##*:}" && finding warning "This is an old ${entry##*:}: $line" \
            "Ask the vendor of the device for an update, and look the device up with python/cve_lookup.py."
    done
    return 0
}

debug_ports() {
    local target="$1" port
    for port in 1234 2323 4444 5555 6666 7777 9999 31337; do
        port_open "$target" "$port" && finding critical "Port $port answers. Debug services use it, and so do back doors." \
            "Find out what is listening on it, and turn it off."
    done
    return 0
}

network_start() {
    local target="$1"
    udp_open "$target" 69 && finding critical "TFTP answers on port 69, so the device may load a program that anyone sends" "Turn it off, and take only signed firmware."
    udp_open "$target" 67 && finding warning "BOOTP answers on port 67, so the device may start from the network" "Turn it off if the plant does not use it."
    return 0
}

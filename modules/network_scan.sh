#!/usr/bin/env bash
# Which devices answer, on which ports, and who made them.

OT_PORTS="102,502,1089-1091,2222,2404,4000,4840,4843,4911,9600,18245,20000,34962-34964,34980,44818,47808,55000-55003"
COMMON_PORTS="21-23,25,53,80,110,111,135,139,161,443,445,993,995,1433,1521,3306,3389,5432,5900,8080,8443"

run_network_scan() {
    local target="$1" found
    part "Devices and ports"

    found="$(live_devices "$target")"
    if ! have nmap && ! have ping; then
        finding info "Whether a device is there was not asked, because neither nmap nor ping is installed here"
    elif [[ -z "$found" ]]; then
        finding info "Nothing answered a ping at $target" "A device can be there and not answer to a ping."
    else
        mapfile -t found <<< "$found"
        finding info "${#found[@]} $([[ ${#found[@]} -eq 1 ]] && echo device || echo devices) answered: $(listed "${found[@]}")"
    fi

    open_ports "$target"
    makers
    if [[ "$target" != */* ]]; then greetings "$target"; fi
}

live_devices() {
    local target="$1" network i
    if have nmap; then
        nmap -n -sn "$target" 2> /dev/null | sed -n 's/^Nmap scan report for //p'
    elif [[ "$target" == */* ]]; then
        network="$(cut -d. -f1-3 <<< "$target")"
        for i in $(seq 1 254); do
            (ping -c 1 -W 1 "$network.$i" > /dev/null 2>&1 && echo "$network.$i") &
            [[ $((i % THREADS)) -eq 0 ]] && wait
        done
        wait
    else
        ping -c 1 -W 2 "$target" > /dev/null 2>&1 && echo "$target"
    fi
}

# 1089-1091 becomes 1089 1090 1091
one_by_one() { local part; for part in ${1//,/ }; do seq "${part%-*}" "${part#*-}"; done; }

open_ports() {
    local target="$1" answer line host port ports all open=()
    all="$(one_by_one "$OT_PORTS,$COMMON_PORTS" | wc -l)"
    if have nmap; then
        answer="$(scan -sT --open -p "$OT_PORTS,$COMMON_PORTS" -oG - "$target")"
        if [[ "$answer" != *"# Nmap done"* ]]; then
            finding warning "nmap did not finish, so the list of open ports is missing"
            return 0
        fi
        # what nmap has tried on one device is not tried again by the other modules
        if [[ "$target" != */* ]]; then
            for port in $(one_by_one "$OT_PORTS,$COMMON_PORTS"); do SEEN[$target:$port]=no; done
        fi
        while read -r line; do
            host="$(awk '{print $2}' <<< "$line")"
            mapfile -t ports < <(grep -oE '[0-9]+/open' <<< "$line" | cut -d/ -f1)
            [[ ${#ports[@]} -gt 0 ]] || continue
            for port in "${ports[@]}"; do SEEN[$target:$port]=yes; done
            finding info "$host answers on ${#ports[@]} of the $((all)) ports tried here: $(listed "${ports[@]}")"
        done < <(grep 'Ports:' <<< "$answer")
    elif [[ "$target" == */* ]]; then
        finding info "The ports of a whole network need nmap, which is not installed here"
    else
        for port in $(one_by_one "$OT_PORTS,$COMMON_PORTS"); do port_open "$target" "$port" && open+=("$port"); done
        [[ ${#open[@]} -gt 0 ]] && finding info "$target answers on ${#open[@]} of the $((all)) ports tried here: $(listed "${open[@]}")"
    fi
    return 0
}

# The first half of a network card's address says who made it. It is read from this machine's own table.
makers() {
    local table line oui name
    local known=(
        "00:00:bc Rockwell Automation" "00:1d:9c Rockwell Automation" "5c:88:16 Rockwell Automation"
        "08:00:06 Siemens" "00:0e:8c Siemens" "00:1b:1b Siemens" "28:63:36 Siemens"
        "00:80:f4 Schneider Electric" "00:00:54 Schneider Electric"
        "00:01:05 Beckhoff" "00:30:11 HMS" "00:30:de WAGO" "00:a0:45 Phoenix Contact"
        "00:90:e8 Moxa" "00:d0:c9 Advantech" "00:00:0a Omron" "08:00:70 Mitsubishi Electric"
        "00:00:64 Yokogawa" "00:40:84 Honeywell"
    )
    if have ip; then table="$(ip neigh 2> /dev/null)"; elif have arp; then table="$(arp -an 2> /dev/null)"; else return 0; fi
    for line in "${known[@]}"; do
        oui="${line%% *}" name="${line#* }"
        grep -qi "$oui" <<< "$table" && finding info "A device made by $name is on this network segment"
    done
    return 0
}

greetings() {
    local target="$1" port text
    have nc || return 0
    for port in 21 22 23; do
        port_open "$target" "$port" || continue
        text="$(greeting "$target" "$port")"
        [[ -n "$text" ]] && once "$text" && finding info "Port $port says: $text"
    done
    return 0
}

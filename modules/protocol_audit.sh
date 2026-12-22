#!/usr/bin/env bash
# Ten industrial protocols: which of them answer, and what that means.

run_protocol_audit() {
    local target="$1"
    CLOSED=()
    part "Industrial protocols"

    protocol "$target" 502 Modbus critical \
        "Modbus answers on port 502. It never asks who is calling, so whoever reaches it can read and write." \
        "Let only the SCADA servers reach port 502, and raise an alarm for a write from anywhere else." modbus-discover
    protocol "$target" 20000 DNP3 critical \
        "DNP3 answers on port 20000. Without Secure Authentication it takes orders from any master." \
        "Turn Secure Authentication on where the outstation has it, and let only the known masters connect." dnp3-info
    protocol "$target" 102 S7 critical \
        "Port 102 answers. Siemens S7 controllers use it, and so do IEC 61850 devices." \
        "Set the protection level of the CPU, turn PUT/GET off, and block the port from the office network." s7-info
    protocol "$target" 44818 EtherNet/IP critical \
        "EtherNet/IP answers on port 44818, and most devices take its commands from anyone." \
        "Keep it inside the control network, and turn CIP Security on where the device has it." enip-info
    protocol "$target" 4840 "OPC UA" warning \
        "OPC UA answers on port 4840. It can be secure, and it depends on how the server is set." \
        "Allow only SignAndEncrypt, turn anonymous users off, and accept each certificate by hand."
    protocol "$target" 1883 MQTT critical \
        "MQTT answers on port 1883, where nothing is encrypted." \
        "Move the clients to port 8883, give each one its own name and password, and limit its topics."
    protocol "$target" 8883 "MQTT with TLS" info "MQTT with TLS answers on port 8883"
    protocol "$target" 9600 FINS critical \
        "Omron FINS answers on port 9600. It never asks for a password." \
        "Keep it on a network of its own that only the engineering station reaches."
    protocol "$target" 5094 HART-IP warning \
        "HART-IP answers on port 5094, so field instruments can be reached over the network." \
        "Let only the maintenance station reach it."

    udp "$target" 47808 BACnet critical \
        "BACnet answers on port 47808, and most devices take its commands from anyone." \
        "Keep it on the building network, and move to BACnet Secure Connect when the devices allow it." bacnet-info
    udp "$target" 5683 CoAP warning \
        "CoAP answers on port 5683." \
        "Use it with DTLS or OSCORE, and do not let it list what the device offers."

    if [[ ${#CLOSED[@]} -gt 0 ]]; then
        finding info "No answer from: $(listed "${CLOSED[@]}")"
    fi
}

# protocol TARGET PORT NAME LEVEL TEXT [WHAT TO DO] [the nmap script that reads its nameplate]
protocol() {
    if ! port_open "$1" "$2"; then CLOSED+=("$3"); return; fi
    once "$2" && finding "$4" "$5" "${6:-}"
    if [[ -n "${7:-}" ]]; then nameplate "$3" "$(scan -sT -p "$2" --script "$7" "$1" | script_lines)"; fi
}

udp() {
    local answer
    if ! have nmap; then CLOSED+=("$3 (needs nmap)"); return; fi
    answer="$(scan -sU -p "$2" ${7:+--script "$7"} "$1")"
    if ! grep -Eq "^$2/udp +open " <<< "$answer"; then CLOSED+=("$3"); return; fi
    finding "$4" "$5" "$6"
    nameplate "$3" "$(script_lines <<< "$answer")"
}

nameplate() {
    local line
    while read -r line; do [[ -n "$line" ]] && finding info "$1 says: $line"; done <<< "$2"
    return 0
}

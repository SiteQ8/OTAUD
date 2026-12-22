#!/usr/bin/env bash
# Controllers, operator screens and serial gateways that can be reached.

run_plc_check() {
    local target="$1"
    part "Controllers and operator screens"
    engineering_ports "$target"
    operator_screens "$target"
    serial_gateways "$target"
    program_transfer "$target"
}

engineering_ports() {
    local target="$1" entry port name what open=0
    local ports=(
        "102:Siemens S7:program" "502:Modbus:values" "44818:EtherNet/IP:program" "2222:EtherNet/IP:values"
        "1089:Foundation Fieldbus HSE:values" "5007:Mitsubishi MELSEC:program" "9600:Omron FINS:program" "18245:GE SRTP:program"
    )
    for entry in "${ports[@]}"; do
        IFS=: read -r port name what <<< "$entry"
        port_open "$target" "$port" || continue
        open=$((open + 1))
        once "$port" || continue
        finding critical "$name answers on port $port. The $what of the controller may be read or changed through it." \
            "Protect the program with a password, keep the key switch on RUN, and let only the engineering station connect."
    done
    if [[ $open -gt 2 ]]; then
        finding critical "$open such ports answer on one device" "Turn off the ones that the plant does not use."
    fi
}

operator_screens() {
    local target="$1" port
    for port in 5900 5901; do
        port_open "$target" "$port" && once "$port" && finding critical "VNC answers on port $port. Whoever connects may see the screen and operate it." \
            "Turn it off, or let it in only through the jump host."
    done
    port_open "$target" 3389 && once 3389 && finding warning "Remote Desktop answers on port 3389" "Let it in only through the jump host, with a second factor."
    for port in 80 443 8080 8443; do
        port_open "$target" "$port" || continue
        fetch "$target" "$port"
        grep -qiE '\b(scada|hmi|wonderware|factorytalk|ignition|wincc|citect|genesis64)\b' <<< "$PAGE" &&
            finding critical "The page on port $port belongs to an operator screen" "Keep it off every network but the control network."
    done
    return 0
}

serial_gateways() {
    local target="$1" port
    for port in 4001 4002 4003 7001 7002 50000 50001; do
        port_open "$target" "$port" && finding warning "Port $port answers, as serial gateways do, so what is behind the gateway can be reached" \
            "Ask for a password on the gateway and encrypt the way to it."
    done
    return 0
}

program_transfer() {
    local target="$1" path answer
    port_open "$target" 80 || return 0
    for path in /upload /firmware /update /config/backup /cgi-bin/upload.cgi; do
        answer="$(status "http://$target:80$path")"
        [[ "$answer" =~ ^(200|30[1278]|401|403)$ ]] && finding warning "The page $path is there, and answers $answer" \
            "Check who may use it, and that it takes only signed files."
    done
    return 0
}

#!/usr/bin/env bash
# SCADA servers, databases, historians and remote access.

run_scada_audit() {
    local target="$1"
    part "SCADA servers"
    platforms "$target"
    databases "$target"
    historians "$target"
    grid_protocols "$target"
    remote_access "$target"
    office_services "$target"
}

platforms() {
    local target="$1" port entry
    local known=(
        "ignition:Ignition" "wonderware|aveva:AVEVA, formerly Wonderware" "factorytalk:FactoryTalk"
        "wincc|simatic:Siemens WinCC or SIMATIC" "citect:Citect SCADA" "genesis64|iconics:ICONICS GENESIS64"
        "vtscada:VTScada" "realflex:RealFlex" "webaccess:Advantech WebAccess"
    )
    for port in 80 443 8080 8443 8088 9090 8888 4911; do
        port_open "$target" "$port" || continue
        fetch "$target" "$port"
        for entry in "${known[@]}"; do
            grep -qiE "${entry%%:*}" <<< "$HEAD$PAGE" || continue
            finding critical "The page on port $port is ${entry#*:}" "Never let it be reached from the internet, and keep its version on your update list."
            break
        done
    done
}

databases() {
    local target="$1" entry
    for entry in "1433:SQL Server" "1521:Oracle" "3306:MySQL or MariaDB" "5432:PostgreSQL" "27017:MongoDB" "6379:Redis"; do
        port_open "$target" "${entry%%:*}" && finding critical "The database ${entry#*:} answers on port ${entry%%:*}" \
            "Let only the SCADA server reach it, over TLS, with an account of its own."
    done
    return 0
}

historians() {
    local target="$1" port
    for port in 5450 5457 5459; do
        port_open "$target" "$port" && finding warning "Port $port answers, which AVEVA PI uses" "Let the offices read a copy in the DMZ, not this one."
    done
    port_open "$target" 14000 && finding warning "Port 14000 answers, which Proficy Historian uses" "Let the offices read a copy in the DMZ, not this one."
    return 0
}

grid_protocols() {
    local target="$1"
    port_open "$target" 2404 && finding critical "IEC 104 answers on port 2404. It has no security of its own." \
        "Carry it inside a VPN, and let only the control centre connect."
    port_open "$target" 135 && finding warning "Port 135 answers, which OPC Classic needs. It opens many more ports behind it." \
        "Move to OPC UA, or put an OPC tunnel in front of it."
    return 0
}

remote_access() {
    local target="$1" entry open=()
    for entry in "22:SSH" "23:Telnet" "3389:Remote Desktop" "5900:VNC" "5901:VNC" "4899:Radmin" "5938:TeamViewer" "8200:GoToMyPC"; do
        port_open "$target" "${entry%%:*}" && open+=("${entry#*:}")
    done
    [[ ${#open[@]} -gt 0 ]] || return 0
    if [[ ${#open[@]} -gt 2 ]]; then
        finding critical "There are ${#open[@]} ways in from a distance: $(listed "${open[@]}")" "Keep one jump host for all of them, with a second factor and a recording."
    else
        finding warning "It can be reached from a distance through $(listed "${open[@]}")" "Let it in only through the jump host, with a second factor."
    fi
}

office_services() {
    local target="$1" entry open=()
    for entry in "53:DNS" "80:HTTP" "443:HTTPS" "389:LDAP" "445:file sharing" "3389:Remote Desktop" "8080:HTTP on 8080"; do
        port_open "$target" "${entry%%:*}" && open+=("${entry#*:}")
    done
    if [[ ${#open[@]} -eq 0 ]]; then
        finding info "No common office service answers"
    else
        finding hand "From where you stand it answers on $(listed "${open[@]}")" "If you stand in the office network, nothing separates it from the plant."
    fi
}

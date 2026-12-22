#!/usr/bin/env bash
# Web pages, SNMP, Telnet, SSH, FTP, time, DNS and TLS.

run_config_audit() {
    local target="$1"
    part "Settings and old services"
    web_pages "$target"
    shipped_passwords "$target"
    snmp "$target"
    remote_shells "$target"
    ftp "$target"
    clock "$target"
    dns "$target"
    tls "$target"
}

web_pages() {
    local target="$1" port name missing server
    for port in 80 443 8080 8443 8888 9090 4443 8000 3000; do
        port_open "$target" "$port" || continue
        fetch "$target" "$port"
        [[ -n "$HEAD" ]] || continue
        server="$(header Server)"
        finding info "A web page answers on port $port, from ${server:-a server that does not give its name}"
        missing=()
        for name in X-Frame-Options Content-Security-Policy X-Content-Type-Options; do
            grep -qi "^$name:" <<< "$HEAD" || missing+=("$name")
        done
        if [[ "$(address "$target" "$port")" == https* ]]; then
            grep -qi '^Strict-Transport-Security:' <<< "$HEAD" || missing+=(Strict-Transport-Security)
        fi
        if [[ ${#missing[@]} -gt 0 ]]; then
            finding warning "The page on port $port does not send: $(listed "${missing[@]}")" \
                "Set them on the device, or on a proxy in front of it."
        fi
        if grep -qi 'index of /\|directory listing' <<< "$PAGE"; then
            finding critical "The page on port $port lists its files" "Turn the listing off."
        fi
    done
}

# Tried only with --passwords, and only when the page asks for a name and a password.
shipped_passwords() {
    local target="$1" pair
    local known=("admin:admin" "admin:" "admin:1234" "admin:wago" "administrator:" "USER:USER" "MANAGER:MANAGER" "CENTUM:CENTUM")
    port_open "$target" 80 || return 0
    if [[ "$(status "http://$target:80/")" != 401 ]]; then return 0; fi
    if [[ $PASSWORDS -eq 0 ]]; then
        finding hand "The page on port 80 asks for a password" \
            "Check that it is not the one the device was shipped with. The option --passwords tries ${#known[@]} well known ones."
        return
    fi
    for pair in "${known[@]}"; do
        case "$(status "http://$target:80/" -u "$pair")" in
            200|302) finding critical "The page on port 80 lets ${pair%%:*} in with a well known password" \
                         "Change it now, and keep the new one in a safe place."
                     return ;;
        esac
        sleep 1
    done
    finding info "The page on port 80 refused ${#known[@]} well known passwords"
}

snmp() {
    local target="$1" name answer
    if ! have snmpwalk; then
        udp_open "$target" 161 && finding warning "SNMP answers on port 161" "Use version 3 with authPriv, and turn versions 1 and 2c off."
        return 0
    fi
    for name in public private admin manager snmp monitor community; do
        answer="$(timeout 5 snmpwalk -v2c -c "$name" "$target" 1.3.6.1.2.1.1.1 2> /dev/null | head -1 | sed 's/.*STRING: //' | clean)"
        [[ -n "$answer" ]] && finding critical "SNMP answers to the community name $name: $answer" \
            "Use version 3 with authPriv, turn versions 1 and 2c off, and let only the monitoring server ask."
    done
    return 0
}

remote_shells() {
    local target="$1" text
    if port_open "$target" 23 && once 23; then
        finding critical "Telnet answers on port 23. Its passwords cross the network as plain text." "Turn it off and use SSH."
    fi
    if port_open "$target" 22; then
        text="$(greeting "$target" 22)"
        if grep -Eq 'SSH-1\.[0-8]|OpenSSH_[1-6]\.|dropbear_0\.[0-4]' <<< "$text"; then
            once "old OpenSSH" && finding warning "SSH on port 22 is an old version: $text" "Ask the vendor of the device for an update."
        else
            finding info "SSH answers on port 22: $text"
        fi
    fi
}

ftp() {
    local target="$1" answer
    port_open "$target" 21 || return 0
    # shellcheck disable=SC2016
    answer="$(timeout 5 bash -c 'exec 3<> "/dev/tcp/$0/21"; read -r _ <&3; printf "USER anonymous\r\n" >&3; read -r _ <&3
        printf "PASS anonymous@\r\n" >&3; read -r line <&3; printf "%s" "$line"' "$target" 2> /dev/null)"
    if [[ "$answer" == 230* ]]; then
        finding critical "FTP lets anyone in without a password" "Turn anonymous access off, or FTP itself."
    else
        finding warning "FTP answers on port 21. Its passwords cross the network as plain text." "Use SFTP."
    fi
}

clock() {
    local target="$1" offset
    have ntpdate || return 0
    offset="$(timeout 5 ntpdate -q "$target" 2> /dev/null | sed -n 's/.*offset \([-+0-9.]*\).*/\1/p' | tail -1)"
    if [[ -n "$offset" ]] && awk -v o="$offset" 'BEGIN { exit !(o > 1 || o < -1) }'; then
        finding warning "Its clock is $offset seconds away from this machine" \
            "Give the plant one source of time, or the logs of an incident will not line up."
    fi
}

dns() {
    local target="$1"
    port_open "$target" 53 && have dig || return 0
    if [[ -n "$(dig "@$target" example.com +short +time=3 +tries=1 2> /dev/null | grep -v '^;')" ]]; then
        finding warning "It answers DNS questions about names outside the plant" "Let it answer only for the plant, and only to the plant."
    fi
}

tls() {
    local target="$1" port text until left version
    have openssl || return 0
    for port in 443 8443 4443 993 995 636; do
        port_open "$target" "$port" || continue
        text="$(timeout 5 openssl s_client -connect "$target:$port" < /dev/null 2>&1)"
        until="$(openssl x509 -noout -enddate <<< "$text" 2> /dev/null | cut -d= -f2)"
        if [[ -n "$until" ]]; then
            left=$((($(date -d "$until" +%s 2> /dev/null || echo 0) - $(date +%s)) / 86400))
            if [[ $left -lt 0 ]]; then
                finding critical "The certificate on port $port ended on $until" "Renew it."
            elif [[ $left -lt 30 ]]; then
                finding warning "The certificate on port $port ends in $left days" "Renew it."
            fi
        fi
        grep -qi 'self-signed\|self signed' <<< "$text" &&
            finding warning "The device signed its own certificate on port $port" "Give it one from the certificate authority of the plant."
        for version in "ssl3 SSL 3.0" "tls1 TLS 1.0" "tls1_1 TLS 1.1"; do
            text="$(timeout 3 openssl s_client -connect "$target:$port" "-${version%% *}" < /dev/null 2>&1)"
            grep -q 'Cipher is [A-Z]' <<< "$text" &&
                finding critical "Port $port still accepts ${version#* }" "Allow TLS 1.2 and later only."
        done
    done
    return 0
}

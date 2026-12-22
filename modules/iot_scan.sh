#!/usr/bin/env bash
# Cameras, printers, hubs, message brokers and where they update from.

run_iot_scan() {
    local target="$1"
    part "Connected devices"
    kinds "$target"
    brokers "$target"
    pages "$target"
    well_known_passwords "$target"
    upnp "$target"
    update_pages "$target"
}

kinds() {
    local target="$1" port
    for port in 9100 515 631; do
        port_open "$target" "$port" && finding warning "Port $port answers, so this is a printer or behaves like one" "Keep printers off the control network."
    done
    port_open "$target" 554 && finding warning "RTSP answers on port 554, so this is probably a camera" "Ask for a password on the stream, and keep cameras on a network of their own."
    for port in 8081 8082 8123; do
        port_open "$target" "$port" || continue
        fetch "$target" "$port"
        grep -qiE 'home.assistant|hubitat|smartthings|zigbee|z-wave|openhab|domoticz' <<< "$PAGE" &&
            finding warning "The page on port $port is a hub for smart devices" "It has no place in a plant."
    done
    return 0
}

brokers() {
    local target="$1"
    port_open "$target" 1883 && once 1883 && finding critical "An MQTT broker answers on port 1883, where nothing is encrypted" \
        "Move it to port 8883. To see whether it takes anyone, run python3 python/mqtt_audit.py -t $target"
    port_open "$target" 5672 && finding warning "An AMQP broker answers on port 5672" "Encrypt it on port 5671, and give each client its own account."
    port_open "$target" 5222 && finding info "XMPP answers on port 5222"
    return 0
}

pages() {
    local target="$1" port title path
    for port in 80 443 8080 8443 8888 8000 3000 4200; do
        port_open "$target" "$port" || continue
        fetch "$target" "$port"
        title="$(tr '\n' ' ' <<< "$PAGE" | sed -n 's/.*<title[^>]*>\([^<]*\)<.*/\1/Ip' | head -1 | clean 80)"
        [[ -n "$title" ]] && finding info "The page on port $port is called: $title"
        if grep -qiE '\b(camera|ipcam|hikvision|dahua|axis|foscam|amcrest)\b' <<< "$PAGE"; then
            finding critical "The page on port $port belongs to a camera" "Keep it off the control network, and change the password it was shipped with."
        elif grep -qiE '\b(router|gateway|modem|access point)\b' <<< "$PAGE"; then
            finding warning "The page on port $port runs a network device" "Let only the network team open it."
        fi
        for path in /api /api/v1 /rest /json /cgi-bin; do
            [[ "$(status "$(address "$target" "$port")$path")" == 200 ]] && finding warning "$path answers on port $port without a sign in" "Check what it gives away."
        done
    done
    return 0
}

# Tried only with --passwords, and only on the first page that asks for a name and a password.
well_known_passwords() {
    local target="$1" port pair
    local known=("admin:admin" "admin:password" "admin:1234" "admin:" "root:root" "root:toor" "admin:123456" "admin:12345" "admin:admin123" "user:user" "pi:raspberry" "ubnt:ubnt")
    [[ $PASSWORDS -eq 1 ]] || return 0
    for port in 80 8080 443; do
        port_open "$target" "$port" || continue
        [[ "$(status "$(address "$target" "$port")/")" == 401 ]] || continue
        for pair in "${known[@]}"; do
            case "$(status "$(address "$target" "$port")/" -u "$pair")" in
                200|302) finding critical "The page on port $port lets ${pair%%:*} in with a well known password" "Change it now, and keep the new one in a safe place."
                         return ;;
            esac
            sleep 1
        done
        return
    done
}

upnp() {
    local target="$1" line
    if port_open "$target" 49152 || port_open "$target" 1900 || udp_open "$target" 1900; then
        finding warning "UPnP answers. A device can use it to open a way in from outside." "Turn it off on every device of the plant."
        while read -r line; do [[ -n "$line" ]] && finding info "UPnP says: $line"; done < <(scan -sU -p 1900 --script upnp-info "$target" | script_lines)
    fi
    return 0
}

update_pages() {
    local target="$1" path answer
    port_open "$target" 80 || return 0
    for path in /upgrade /ota /fwupdate /cgi-bin/firmware; do
        answer="$(status "http://$target:80$path")"
        [[ "$answer" =~ ^(200|30[1278]|401|403)$ ]] && finding warning "The page $path is there over plain HTTP, and answers $answer" \
            "Take updates over HTTPS only, and only when they are signed."
    done
    return 0
}

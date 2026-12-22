#!/usr/bin/env bash
# Six measurements, and what a standard asks you to check by hand.
# The measurements say something about one device. They do not say that a plant complies with anything.

run_compliance() {
    local target="$1"
    measurements "$target"
    case "$STANDARD" in
        iec62443)  iec62443 ;;
        nist80082) nist80082 ;;
        nerccip)   nerccip ;;
        iso27001)  iso27001 ;;
        all)       iec62443; nist80082; nerccip; iso27001 ;;
    esac
}

measurements() {
    local target="$1" passed=0 asked=0 port name open=() missing=0
    part "Six measurements"

    port_open "$target" 443 || port_open "$target" 8443 || ! { port_open "$target" 80 || port_open "$target" 8080; }
    measured $? "It has no web page in plain HTTP alone" "Its web page is there only in plain HTTP"
    ! port_open "$target" 23
    measured $? "Telnet is off" "Telnet is on"
    ! port_open "$target" 21
    measured $? "FTP is off" "FTP is on"

    if have snmpwalk; then
        [[ -z "$(timeout 3 snmpwalk -v2c -c public "$target" 1.3.6.1.2.1.1.1 2> /dev/null | head -1)" ]]
        measured $? "SNMP does not answer to the name public" "SNMP answers to the name public"
    fi

    for port in 102 502 9600 20000 44818; do port_open "$target" "$port" && open+=("$port"); done
    [[ ${#open[@]} -eq 0 ]]
    measured $? "No industrial protocol answers from here" "Industrial protocols answer from here, on port $(listed "${open[@]}")"

    for port in 443 80; do
        port_open "$target" "$port" || continue
        fetch "$target" "$port"
        for name in X-Frame-Options Content-Security-Policy X-Content-Type-Options; do
            grep -qi "^$name:" <<< "$HEAD" || missing=$((missing + 1))
        done
        [[ $missing -eq 0 ]]
        measured $? "Its page sends the security headers" "Its page leaves out $missing of 3 security headers"
        break
    done

    finding info "$passed of $asked measurements passed. They describe this one device and no more."
}

# measured RESULT GOOD BAD, where the result is the exit status of the line before it
measured() {
    asked=$((asked + 1))
    if [[ $1 -eq 0 ]]; then
        passed=$((passed + 1))
        finding info "Passed: $2"
    else
        finding warning "Failed: $3"
    fi
}

ask() { finding hand "$1" "$2"; }

iec62443() {
    part "IEC 62443-3-3, by hand"
    ask "SR 1.1 Human user identification and authentication" "Does every person have an account of their own, on every screen?"
    ask "SR 2.1 Authorization enforcement" "Can an operator change a program, or only an engineer?"
    ask "SR 2.2 Wireless use control" "Is there a wireless access point in the plant that nobody asked for?"
    ask "SR 3.1 Communication integrity" "Would anyone notice a changed value on the way to a controller?"
    ask "SR 3.2 Malicious code protection" "What stops a program that somebody brings on a USB stick?"
    ask "SR 4.1 Information confidentiality" "Are recipes, drawings and backups encrypted where they are kept?"
    ask "SR 5.1 Network segmentation" "Are the zones and conduits drawn, and does the firewall follow the drawing?"
    ask "SR 6.1 Audit log accessibility" "Can you read who changed what last month?"
    ask "SR 6.2 Continuous monitoring" "Does somebody watch the control network, and with what?"
    ask "SR 7.1 Denial of service protection" "Does the process keep running when the network is flooded?"
    ask "SR 7.4 Control system recovery and reconstitution" "Could you rebuild a controller after a failure, from a spare and a backup that was tried?"
}

nist80082() {
    part "NIST SP 800-82 Rev. 3, by hand"
    ask "Section 3, the OT cybersecurity program" "Who answers for the security of the plant, by name?"
    ask "Section 4, managing risk" "Is there a list of every device, and did somebody think through what happens when each one fails?"
    ask "Section 5, architecture" "Does all traffic between the offices and the plant stop in a DMZ?"
    ask "Section 5, architecture" "Does the firewall allow only the industrial protocols that are needed, by name?"
    ask "Section 6, protect" "Are the services that nobody uses turned off, and is the cabinet locked?"
    ask "Section 6, protect" "Are updates tried on a test bench and installed when the plant stops?"
}

nerccip() {
    part "NERC CIP, by hand"
    ask "CIP-002 Categorization" "Is each system rated as high, medium or low impact?"
    ask "CIP-005 R1 Electronic Security Perimeter" "Is the perimeter drawn, with every access point on it?"
    ask "CIP-005 R2 Remote access" "Does every remote session need a second factor and pass through an intermediate system?"
    ask "CIP-007 R1 Ports and services" "Is every open port on this device one that you can explain?"
    ask "CIP-007 R2 Security patches" "Is every new patch looked at within 35 days?"
    ask "CIP-007 R3 Malicious code" "What detects it on this device, or around it?"
    ask "CIP-007 R4 Event monitoring" "Are failed logins recorded, and does somebody read them?"
    ask "CIP-007 R5 System access" "Is it written down who knows each shared password, and is it changed at least every 15 months?"
    ask "CIP-010 R1 and R2 Changes" "Is there a baseline, and is it compared at least every 35 days?"
    ask "CIP-010 R3 Vulnerability assessment" "When was the last one? It is due every 15 months."
    ask "CIP-011 R1 and R2 Information" "Are drawings and settings protected, and wiped before a device is reused or thrown away?"
}

iso27001() {
    part "ISO/IEC 27001:2022 Annex A, by hand"
    ask "A.5.1 Policies" "Does the security policy say anything about the plant?"
    ask "A.5.9 Inventory" "Are the devices of the plant in the inventory, with an owner each?"
    ask "A.5.12 Classification" "Is it clear which plant data is sensitive?"
    ask "A.5.15 and A.5.18 Access" "Who approves access to the plant, and when was it last reviewed?"
    ask "A.5.29 and A.5.30 Continuity" "Can the plant run by hand, and was that ever tried?"
    ask "A.5.37 Operating procedures" "Is the way to restore a controller written down?"
    ask "A.8.7 Malware" "How is it kept out of machines that cannot run antivirus software?"
    ask "A.8.8 Technical vulnerabilities" "Who reads the advisories of your vendors?"
    ask "A.8.15 and A.8.16 Logs and monitoring" "Do the logs of the plant reach the people who watch the rest?"
    ask "A.8.22 Segregation of networks" "Can a laptop in the offices reach a controller?"
}

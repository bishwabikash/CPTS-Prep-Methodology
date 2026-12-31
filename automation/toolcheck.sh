#!/usr/bin/env bash
# no tool: ctf/scripts/preflight.sh covers the target path and MTU only; nothing installed checks this repo's tool list
# usage: toolcheck.sh [-q]     -q prints problems only; exit 1 if a required item is missing
set -u
QUIET=0; [ "${1:-}" = "-q" ] && QUIET=1
FAIL=0; WARN=0
SUDO_PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

ok()   { [ "$QUIET" = 1 ] || printf '  \033[32mok\033[0m    %s\n' "$1"; }
miss() { printf '  \033[31mMISS\033[0m  %-24s %s\n' "$1" "$2"; FAIL=$((FAIL+1)); }
warn() { printf '  \033[33mwarn\033[0m  %-24s %s\n' "$1" "$2"; WARN=$((WARN+1)); }
head_() { printf '\n%s\n' "$1"; }

need() {
  local level=$1 cmd hint; shift
  for item in "$@"; do
    cmd=${item%%=*}; hint=${item#*=}; [ "$hint" = "$item" ] && hint="sudo apt install $cmd"
    if command -v "$cmd" >/dev/null 2>&1; then ok "$cmd"; else "$level" "$cmd" "$hint"; fi
  done
}

atleast() {
  local name=$1 min=$2 have=$3
  if [ -z "$have" ]; then miss "$name version" "could not read it; need >= $min"
  elif [ "$(printf '%s\n%s\n' "$min" "$have" | sort -V | head -1)" = "$min" ]; then ok "$name $have (>= $min)"
  else miss "$name $have" "need >= $min: sudo apt install --only-upgrade $name"; fi
}

file() { if [ -s "$2" ]; then ok "$1"; else "$3" "$1" "$4"; fi; }
ver() { timeout 25 "$@" 2>&1 </dev/null | grep -oE '[0-9]+\.[0-9]+(\.[0-9]+)?' | head -1; }

head_ "Enumeration"
need miss nmap nxc=netexec smbclient rpcclient=smbclient ldapsearch=ldap-utils dig=bind9-dnsutils snmpwalk=snmp enum4linux-ng onesixtyone smtp-user-enum showmount=nfs-common
need warn rustscan masscan ipmitool ike-scan knock="sudo apt install knockd"

head_ "Web"
need miss ffuf feroxbuster gobuster whatweb nuclei sqlmap wpscan searchsploit=exploitdb
need warn jwt_tool="see kali-field-manual.md" git-dumper="pipx install git-dumper" ysoserial="see kali-field-manual.md"

head_ "Active Directory"
need miss kerbrute="go install github.com/ropnop/kerbrute@latest" bloodyad certipy-ad bloodhound-ce-python=bloodhound-ce-python coercer responder evil-winrm impacket-secretsdump=impacket-scripts impacket-ntlmrelayx=impacket-scripts ntpdate="sudo apt install ntpsec-ntpdate" faketime
need warn rusthound-ce="cargo install rusthound-ce" krbrelayx mitm6 donpapi="pipx install --python python3.13 git+https://github.com/login-securite/DonPAPI" pre2k="pipx install git+https://github.com/garrettfoster13/pre2k" PetitPotam.py="github.com/topotam/PetitPotam" targetedKerberoast.py="github.com/ShutdownRepo/targetedKerberoast"

head_ "Cracking, shells, pivoting"
need miss hashcat john hydra msfconsole=metasploit-framework chisel ligolo-proxy=ligolo-ng proxychains4 sshuttle socat
need warn sliver-client=sliver penelope username-anarchy="github.com/urbanadventurer/username-anarchy"

head_ "Reporting"
need miss reptor="pipx install reptor"
need warn flameshot
if [ -s "$HOME/.sysreptor/config.yaml" ]; then ok "reptor configured"; else warn "reptor config" "run: reptor conf   (needs your SysReptor URL + API token)"; fi

head_ "Files"
file rockyou.txt /usr/share/wordlists/rockyou.txt miss "sudo gunzip /usr/share/wordlists/rockyou.txt.gz"
file seclists /usr/share/seclists/README.md miss "sudo apt install seclists"
file OneRuleToRuleThemAll /usr/share/hashcat/rules/OneRuleToRuleThemAll.rule warn "github.com/NotSoSecure/password_cracking_rules"
file linpeas /usr/share/peass/linpeas/linpeas.sh warn "sudo apt install peass"
file winpeas /usr/share/peass/winpeas/winPEASx64.exe warn "sudo apt install peass"
file pspy64 /usr/share/pspy/pspy64 warn "sudo apt install pspy"
file SharpHound /usr/share/sharphound/SharpHound.exe warn "sudo apt install sharphound"
file Rubeus /usr/share/windows-resources/rubeus/Rubeus.exe warn "sudo apt install rubeus"

head_ "Versions"
atleast netexec 1.5.1 "$(ver nxc --version)"
atleast certipy-ad 5.0 "$(ver certipy-ad -v)"
atleast impacket-scripts 0.13.0 "$(ver impacket-secretsdump)"

head_ "Machine"
for t in nmap nxc responder; do
  PATH=$SUDO_PATH command -v "$t" >/dev/null 2>&1 && ok "sudo finds $t" || miss "sudo $t" "installed outside sudo's PATH"
done
FREE=$(df -Pk "$HOME" | awk 'NR==2 {print int($4/1048576)}')
if [ "$FREE" -ge 15 ]; then ok "disk: ${FREE}G free in home"; else warn "disk: ${FREE}G free" "loot, BloodHound and screenshots need room; aim for 15G"; fi
# Burp and BloodHound CE both default to 8080; whichever starts second fails or shadows the other
if ss -ltnH 'sport = :8080' 2>/dev/null | grep -q .; then warn "port 8080 busy" "Burp and BloodHound both use it"; else ok "port 8080 free"; fi
# 1350: HTB tunnels blackhole larger packets, which looks like a dead target
if ip link show tun0 >/dev/null 2>&1; then
  MTU=$(cat /sys/class/net/tun0/mtu)
  if [ "$MTU" -le 1380 ]; then ok "tun0 up, mtu $MTU"; else warn "tun0 mtu $MTU" "if large replies hang: sudo ip link set dev tun0 mtu 1350"; fi
else warn "tun0" "VPN is not connected"; fi

printf '\n%s missing, %s warnings\n' "$FAIL" "$WARN"
[ "$FAIL" -eq 0 ]

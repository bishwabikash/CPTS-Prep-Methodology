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

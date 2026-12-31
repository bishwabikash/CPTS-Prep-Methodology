import subprocess,re,json,glob,datetime
out=subprocess.run(['dpkg-query','-W','-f=${Package}\x1f${db:Status-Abbrev}\x1f${Version}\x1f${binary:Summary}\x1f${Homepage}\x1f${Depends}, ${Recommends}\x1e'],capture_output=True,text=True).stdout
P={}
for r in out.split('\x1e'):
    f=r.split('\x1f')
    if len(f)==6 and f[1].startswith('ii'): P[f[0]]=f[1:]
m=set()
for k in P:
    if k.startswith('kali-tools-') or k in('kali-linux-everything','kali-linux-large','kali-linux-default','kali-linux-headless'):
        for d in re.split(r'[,|]',P[k][4]):
            d=re.sub(r'[\s(:].*','',d.strip())
            if d in P and not d.startswith('kali-'): m.add(d)
for f in glob.glob('/usr/share/applications/kali-*.desktop'):
    p=re.search(r'^X-Kali-Package=(.*)$',open(f,errors='replace').read(),re.M)
    if p: m|={q for q in re.split(r'[;, ]+',p[1].strip()) if q in P}
res={}
for p in m:
    fl=subprocess.run(['dpkg','-L',p],capture_output=True,text=True).stdout.split('\n')
    res[p]=dict(ver=P[p][1],desc=P[p][2],url=P[p][3],bins=sorted({x.split('/')[-1] for x in fl if re.match(r'^(/usr)?/(s?bin|games)/[^/]+$',x)}))
json.dump(dict(date=datetime.date.today().isoformat(),packages=res),open('inv.json','w'),indent=0); print(len(res))
man=subprocess.run(['apt-mark','showmanual'],capture_output=True,text=True).stdout.split()
print('MANUAL not in inv:',' '.join(x for x in man if x not in res and not x.startswith(('kali-','lib','fonts','linux-'))))
for p in ['impacket-scripts','python3-impacket','hashcat-utils','john','metasploit-framework','thc-ipv6','sleuthkit','oletools','hcxtools','responder','krbrelayx','passing-the-hash','nmap','dsniff','ipv6toolkit','irpas','readpe','poshc2','plaso','sippts','sipvicious','wifipumpkin3','osrframework','smbclient','samba-common-bin','ubertooth','netsniff-ng','vpnc','spike','kali-menu','snmp','rizin','radare2','mdbtools','cloudbrute']:
    if p in res: print(p,':',' '.join(res[p]['bins']))

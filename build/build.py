import json,re,html,subprocess,sys
J=json.load(open('inv.json')); I=J['packages']; n0=len(I); o=subprocess.run(['dpkg-query','-W','-f=${Package}\x1f${db:Status-Abbrev}\x1f${Version}\x1f${binary:Summary}\x1f${Homepage}\n'],capture_output=True,text=True).stdout
D={f[0]:f for f in (l.split('\x1f') for l in o.splitlines()) if f[1][:2]=='ii'}
def add(p):
    if p in I: return True
    if p not in D: print('skipped, not installed and not in inv.json:',p,file=sys.stderr); return False
    f=D[p]; b=[x.split('/')[-1] for x in subprocess.run(['dpkg','-L',p],capture_output=True,text=True).stdout.split('\n') if re.match(r'^(/usr)?/(s?bin|games)/[^/]+$',x)]
    I[p]=dict(ver=f[2],desc=f[3],url=f[4],bins=sorted(set(b)))
    return True
S=[];where={}
for fn in('d1.txt','d2.txt','d3.txt'):
    for l in open(fn):
        l=l.rstrip('\n')
        if not l.strip(): continue
        a=[x.strip() for x in l.split(' @@ ')]
        if l[0]=='#': S.append(dict(id=a[0][2:],t=a[1],intro=a[2],e=[])); continue
        ps=[]
        for p in a[0].split(','):
            if p.endswith('*'): ps+=sorted(x for x in {*D,*I} if x.startswith(p[:-1]))
            else: ps.append(p)
        for p in ps:
            if p[0]!='+' and add(p): assert p not in where,p; where[p]=S[-1]
        S[-1]['e'].append((ps,a[1],[c.strip(' @') for c in a[2:] if c.strip(' @')]))
assert not set(I)-set(where), set(I)-set(where)
npk=len(I); nb=len({b for v in I.values() for b in v['bins']}); nex=sum(len(x[2]) for s in S for x in s['e'])
date=J['date']
if len(I)>n0: json.dump(J,open('inv.json','w'),indent=0)
lead=f"{npk} security packages providing {nb} commands, plus the tools you installed outside apt. Versions are from this machine's package database on {date} (Kali 2026.4). Use these tools only on systems you own or have written permission to test."
def names(ps): return [p.lstrip('+') for p in ps]
def short(ps):
    n=names(ps); k=[x for x in n if not x.startswith('kismet-capture-')]
    return ', '.join(k)+(' and '+str(len(n)-len(k))+' capture drivers' if len(k)<len(n) else '')
# markdown
m=['# Kali CTF and pentest field manual','',lead,'',open('play.md').read(),'']
for s in S:
    m+=['## '+s['t'],'',s['intro'],'']
    for ps,w,c in s['e']:
        m+=['### '+short(ps),w+'.' if w[-1] not in '.!?)' else w,'']+(['```bash']+c+['```',''] if c else [])
m+=['## Full package index','','| Package | Version | Description | Commands | Section |','|---|---|---|---|---|']
for p in sorted(I): v=I[p]; m.append('| '+' | '.join(x.replace('|','\\|') for x in(p,v['ver'],v['desc'],' '.join(v['bins']) or '(library or data)',where[p]['t'].split('.')[0]))+' |')
open('../kali-field-manual.md','w').write('\n'.join(m)+'\n')
# html
def inl(t):
    t=html.escape(t,quote=False); t=re.sub(r'`([^`]+)`',r'<code>\1</code>',t); t=re.sub(r'\[([^\]]+)\]\(([^)\s]+)\)',r'<a href="\2">\1</a>',t); return re.sub(r'\*\*(.+?)\*\*',r'<b>\1</b>',t)
def cmd(c): return f'<div class=c><pre>{html.escape(c)}</pre><button type=button aria-label="Copy command">Copy</button></div>'
def md(t):
    out=[];L=t.split('\n');i=0
    while i<len(L):
        l=L[i]
        if l.startswith('## '): out.append(f'<h3>{inl(l[3:])}</h3>')
        elif l.startswith('```'):
            i+=1;b=[]
            while not L[i].startswith('```'): b.append(L[i]);i+=1
            out.append(cmd('\n'.join(b)))
        elif l.startswith('|'):
            r=[]
            while i<len(L) and L[i].startswith('|'): r.append([x.strip() for x in L[i].strip('|').split('|')]);i+=1
            i-=1; out.append('<div class=tw><table><tr>'+''.join(f'<th>{inl(x)}</th>' for x in r[0])+'</tr>'+''.join('<tr>'+''.join(f'<td>{inl(x)}</td>' for x in q)+'</tr>' for q in r[2:])+'</table></div>')
        elif re.match(r'\d+\. |- ',l):
            tg='ol' if l[0].isdigit() else 'ul';b=[]
            while i<len(L) and re.match(r'\d+\. |- ',L[i]): b.append('<li>'+inl(re.sub(r'^(\d+\.|-) ','',L[i])));i+=1
            i-=1; out.append(f'<{tg}>'+''.join(b)+f'</{tg}>')
        elif l.strip(): out.append(f'<p>{inl(l)}</p>')
        i+=1
    return '\n'.join(out)
body=[]
for s in S:
    body.append(f'<section id="{s["id"]}"><h2>{inl(s["t"])}</h2><p class=in>{inl(s["intro"])}</p>')
    for ps,w,c in s['e']:
        k=s['t']+' '+' '.join(names(ps))+' '+' '.join(b for p in ps if p in I for b in I[p]['bins'])
        ver=I[ps[0]]['ver'] if len(ps)==1 and ps[0] in I else ''
        body.append(f'<article data-k="{html.escape(k.lower())}"><h4>{html.escape(short(ps))}<small>{html.escape(ver)}</small></h4><p>{inl(w)}</p>{"".join(map(cmd,c))}</article>')
    body.append('</section>')
idx=''.join(f'<tr><td>{p}<small>{html.escape(I[p]["ver"])}</small></td><td>{html.escape(I[p]["desc"])}</td><td><code>{" ".join(I[p]["bins"]) or "(library or data)"}</code></td><td><a href="#{where[p]["id"]}">{where[p]["t"].split(".")[0]}</a></td></tr>' for p in sorted(I))
nav='<a href="#start">Start here</a>'+''.join(f'<a href="#{s["id"]}">{inl(s["t"])}</a>' for s in S)+'<a href="#index">Full package index</a>'
vs=''.join(f'<label>${v} {n}<input data-v="{v}" placeholder="{h}" autocomplete=off spellcheck=false></label>' for v,n,h in [('IP','target','10.10.11.5'),('DOM','domain','box.htb'),('DC','DC address','10.10.11.5'),('URL','web target','http://box.htb'),('LHOST','your address','10.10.14.2'),('U','user','user'),('P','password','password'),('NTHASH','NT hash','32 hex characters')])
page=open('tpl.html').read()
for a,b in dict(LEAD=inl(lead),NAV=nav,VARS=vs,START=md(open('play.md').read()),BODY='\n'.join(body),IDX=idx).items(): page=page.replace('{{'+a+'}}',b)
open('../kali-field-manual.html','w').write(page)
print(npk,nb,nex,len(S),len(page))

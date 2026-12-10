#!/usr/bin/env python3
"""Build data/foreign-ranges.txt from official feeds + RIPEstat ASN prefixes."""
import datetime, ipaddress, json, re, urllib.request
from pathlib import Path

UA={'User-Agent':'Mozilla/5.0 outage-scanner data builder'}
sections=[]
def fetch(url,timeout=40):
    req=urllib.request.Request(url,headers=UA)
    return urllib.request.urlopen(req,timeout=timeout).read()
skipped_v6=0
def nets(items):
    # The scanner is IPv4-only (by design), so IPv6 prefixes are dropped
    # on purpose; they are counted and reported at the end.
    global skipped_v6
    out=set()
    for x in items:
        try:
            n=ipaddress.ip_network(str(x).strip(),strict=False)
        except Exception:
            continue
        if n.version==6:
            skipped_v6+=1
        elif n.prefixlen>=8:
            out.add(n)
    return out
def add(name,items,source):
    ns=nets(items)
    if ns:
        sections.append((name,sorted(ns,key=lambda n:(int(n.network_address),n.prefixlen)),source))
    print(name,len(ns))
    return len(ns)

# Official feeds
add('Google services',[p.get('ipv4Prefix') for p in json.loads(fetch('https://www.gstatic.com/ipranges/goog.json'))['prefixes']],'goog.json')
add('Google Cloud',[p.get('ipv4Prefix') for p in json.loads(fetch('https://www.gstatic.com/ipranges/cloud.json'))['prefixes']],'cloud.json')
add('Cloudflare',fetch('https://www.cloudflare.com/ips-v4').decode().splitlines(),'cloudflare ips-v4')
add('Fastly',json.loads(fetch('https://api.fastly.com/public-ip-list'))['addresses'],'fastly public-ip-list')
aws=json.loads(fetch('https://ip-ranges.amazonaws.com/ip-ranges.json'))
add('AWS + CloudFront',[p['ip_prefix'] for p in aws['prefixes']],'aws ip-ranges.json')
add('Gcore CDN',json.loads(fetch('https://api.gcore.com/cdn/public-net-list'))['addresses'],'gcore public-net-list')
add('Telegram',fetch('https://core.telegram.org/resources/cidr.txt').decode().splitlines(),'telegram cidr.txt')
try:
    ak=fetch('https://techdocs.akamai.com/property-manager/pdfs/akamai_ipv4_CIDRs.txt').decode(errors='ignore')
    add('Akamai (origin ACL supernets, not edges)',re.findall(r'\b\d+\.\d+\.\d+\.\d+/\d+\b',ak),'akamai_ipv4_CIDRs.txt')
except Exception as e: print('Akamai ERR',e)
try:
    bunny=json.loads(fetch('https://bunnycdn.com/api/system/edgeserverlist'))
    ips=[]
    def walk(x):
        if isinstance(x,dict):
            for v in x.values(): walk(v)
        elif isinstance(x,list):
            for v in x: walk(v)
        elif isinstance(x,str) and re.fullmatch(r'\d+\.\d+\.\d+\.\d+',x): ips.append(x+'/32')
    walk(bunny); add('BunnyCDN edges',ips,'bunny edgeserverlist')
except Exception as e: print('Bunny ERR',e)
for name,url in [
 ('CDN77','https://prefixlists.tools.cdn77.com/public_lmax_prefixes.json'),
 ('CacheFly','https://cachefly.cachefly.net/ips/cdn.txt'),
 ('Zoom','https://assets.zoom.us/docs/ipranges/ZoomMeetings.txt'),
 ('Discord egress','https://cdn.discordapp.com/ipranges/discord.json'),
 ('Vercel geofeed','https://ip-ranges.vercel-infra.com/geofeed.csv'),
 ('Fly.io geofeed','https://geofeed.flyio.net/geofeed.csv'),
 ('Vultr geofeed','https://geofeed.constant.com/'),
 ('DigitalOcean geofeed','https://digitalocean.com/geo/google.csv'),
 ('Oracle Cloud','https://docs.oracle.com/en-us/iaas/tools/public_ip_ranges.json'),
]:
    try:
        txt=fetch(url).decode(errors='ignore')
        add(name,re.findall(r'\b\d+\.\d+\.\d+\.\d+/\d+\b',txt),url)
    except Exception as e: print(name,'ERR',e)
try:
    meta=json.loads(fetch('https://api.github.com/meta',60))
    vals=[]
    def walk(x):
        if isinstance(x,dict):
            for v in x.values(): walk(v)
        elif isinstance(x,list):
            for v in x: walk(v)
        elif isinstance(x,str) and '/' in x: vals.append(x)
    walk(meta); add('GitHub',vals,'api.github.com/meta')
except Exception as e: print('GitHub ERR',e)

# Azure: prefer the official ServiceTags JSON (the download page links a
# new dated file every week, so the link is scraped). If that fails the
# AS8075 announced prefixes below are used instead.
azure_ok=False
try:
    page=fetch('https://www.microsoft.com/en-us/download/details.aspx?id=56519').decode(errors='ignore')
    m=re.search(r'https://download\.microsoft\.com/download/[^"\']+ServiceTags_Public_\d+\.json',page)
    if m:
        tags=json.loads(fetch(m.group(0),120))
        vals=[p for v in tags['values'] for p in v['properties']['addressPrefixes']]
        azure_ok=add('Microsoft / Azure',vals,'Azure ServiceTags_Public')>0
except Exception as e: print('Azure ServiceTags ERR (falling back to AS8075):',e)

ASNS={
 **({} if azure_ok else {'Microsoft / Azure':[8075]}),'Meta (Facebook/Instagram/WhatsApp)':[32934,63293,11917],
 'Apple':[714,6185],'X / Twitter':[13414],'TikTok / ByteDance':[396986,138699,150436],
 'Netflix':[2906,40027,55095],'Steam / Valve':[32590],'PlayStation':[33353],
 'Wikimedia':[14907],'Anthropic':[399358],'Railway':[400940],'Hetzner':[24940],
 'OVHcloud':[16276],'Alibaba Cloud':[45102,37963,134963],'Tencent Cloud':[132203,45090],
 'Huawei Cloud':[136907],'Yandex':[13238,200350],'VK / Mail.ru':[47541,47764,28709],
 'Linode':[63949],'Scaleway':[12876],'Medianova':[21245],'KeyCDN':[44239],
 'CDNetworks':[36408],'Servers.com':[7979],'Proton':[62371],'Mozilla':[36856,42037],
 'Adobe':[15224,1313],'Epic Games':[4356],'Twitch':[46489],
}
for name,asns in ASNS.items():
    vals=[]
    for asn in asns:
        try:
            d=json.loads(fetch(f'https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS{asn}'))
            vals += [p['prefix'] for p in d['data']['prefixes']]
        except Exception as e: print(name,asn,'ERR',e)
    if add(name,vals,'RIPEstat AS'+','.join(map(str,asns)))==0:
        print('WARNING: no prefixes for',name,asns,'- the ASN may have changed; check it by hand (e.g. Twitch AS46489).')

add('Netlify known load balancers',['75.2.60.5/32','104.198.14.52/32','52.52.192.191/32','13.52.188.95/32'],'no public list; known IPs, may change')

out=Path(__file__).resolve().parent.parent/'data'/'foreign-ranges.txt'
lines=['# Generated: '+datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%d'),
'# Important foreign IP ranges for testing from inside Iran — outage-scanner data file',
'# Built by tools/update-foreign-ranges.py from official feeds + RIPEstat announced prefixes.',
'# Sampled from the menu (TCP scan -> all important foreign IPs, Iran view only); never scanned whole by default.','']
total=0
for name,ns,source in sections:
    lines.append(f'# --- {name} ({len(ns)} CIDRs; {source}) ---')
    lines += [str(n) for n in ns]
    lines.append('')
    total+=len(ns)
out.write_text('\n'.join(lines))
print('IPv6 prefixes skipped on purpose (scanner is IPv4-only):',skipped_v6)
print('TOTAL sections',len(sections),'CIDRs',total,'->',out)

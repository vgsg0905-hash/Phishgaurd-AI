"""Static URL/domain inspection only. No URL is ever visited or resolved."""
import ipaddress, re
from urllib.parse import urlsplit
SHORT={'bit.ly','tinyurl.com','t.co','goo.gl','is.gd','ow.ly','cutt.ly','rb.gy'}
TLDS=('.zip','.mov','.xyz','.top','.tk','.click','.ru')

def domain(host):  # heuristic registrable domain (no public suffix list)
    p=host.split('.')
    n=3 if len(p)>2 and p[-2] in('co','com','org','gov','ac','net') and len(p[-1])==2 else 2
    return '.'.join(p[-n:])

def analyze(url):
    try: u=urlsplit(url if '://' in url else 'http://'+url); host=(u.hostname or '').rstrip('.')
    except ValueError: u,host=None,''
    if not host: return {'url':url,'domain':'','https':False,'ip':None,'score':0,'findings':['Could not parse URL'],'reputation':'Not verified'}
    f=[];ip=None
    try: ip=str(ipaddress.ip_address(host))
    except ValueError: pass
    def add(c,pts,msg):
        if c: f.append((pts,msg))
    add(ip,12,'IP address used instead of a domain')
    add(u.scheme!='https',5,'No HTTPS')
    add(host in SHORT,8,'URL shortener hides the destination')
    add(any(x.startswith('xn--') for x in host.split('.')) or not host.isascii(),12,'Punycode or non-ASCII host (possible homograph)')
    add('@' in u.netloc,12,'"@" in the address disguises the real host')
    add(not ip and host.count('.')>=3,6,'Unusually deep subdomains')
    add(host.endswith(TLDS),6,'Top-level domain often seen in abuse')
    add(re.search(r'log-?in|verify|secure|account|password|update',url,re.I),5,'Credential-related words in URL')
    return {'url':url,'domain':ip or domain(host),'https':u.scheme=='https','ip':ip,'score':min(100,sum(p for p,_ in f)*4),
      'points':sum(p for p,_ in f),'findings':[m for _,m in f],'reputation':'Not verified (no external source)'}

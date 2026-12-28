import email, re
from email import policy
from email.utils import parseaddr
from html.parser import HTMLParser

class Links(HTMLParser):
    def __init__(s): super().__init__(); s.links=[]; s.text=[]; s.href=None; s.buf=''; s.form=False
    def handle_starttag(s,t,a):
        if t=='a': s.href=dict(a).get('href'); s.buf=''
        if t in('form','script'): s.form=True
    def handle_endtag(s,t):
        if t=='a' and s.href: s.links.append((s.href,s.buf.strip())); s.href=None
    def handle_data(s,d): s.text.append(d); s.buf+=d

def parse(raw, sender='', subject=''):
    if not re.match(r'\s*[\w-]+:', raw): raw='\n'+raw
    m=email.message_from_string(raw.lstrip(' \t') if raw[0]!='\n' else raw, policy=policy.default)
    text,html,files='','',[]
    for p in m.walk():
        if p.is_multipart(): continue
        name=p.get_filename()
        data=p.get_payload(decode=True) or b''
        if name: files.append({'name':name,'type':p.get_content_type(),'size':len(data)}); continue
        body=data.decode('utf-8','replace')
        if p.get_content_type()=='text/html': html+=body
        else: text+=body
    h=Links(); h.feed(html)
    get=lambda k:str(m.get(k,'') or '')
    frm=sender or get('From'); name,addr=parseaddr(frm)
    urls=re.findall(r'https?://[^\s<>"\')\]]+',text)+[u for u,_ in h.links if u.startswith('http')]
    return {'from_name':name,'from':addr.lower(),'to':get('To'),'subject':subject or get('Subject'),
      'reply_to':parseaddr(get('Reply-To'))[1].lower(),'return_path':parseaddr(get('Return-Path'))[1].lower(),
      'message_id':get('Message-ID'),'date':get('Date'),'received':[str(x) for x in m.get_all('Received',[])],
      'auth':' '.join(str(x) for x in m.get_all('Authentication-Results',[])),
      'text':text+' '+' '.join(h.text),'links':h.links,'form':h.form,'files':files,
      'urls':list(dict.fromkeys(u.rstrip('.,;') for u in urls))[:50]}

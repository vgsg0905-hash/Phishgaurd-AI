import re
from email_parser import parse
from url_analyzer import analyze, domain
from header_analyzer import auth_results
from risk_engine import score
BRANDS={'paypal':'paypal.com','microsoft':'microsoft.com','google':'google.com','amazon':'amazon.com','apple':'apple.com','netflix':'netflix.com'}
FREE={'gmail.com','yahoo.com','outlook.com','hotmail.com','proton.me'}
dom=lambda a:domain(a.split('@')[-1]) if '@' in a else ''

def detect(raw,sender='',subject=''):
    e=parse(raw,sender,subject); F=[]
    def add(i,cat,pts,title,why,evidence,nxt):
        F.append({'id':i,'category':cat,'points':pts,'severity':'High' if pts>=10 else 'Medium' if pts>=6 else 'Low',
          'title':title,'why':why,'evidence':str(evidence)[:250],'next':nxt})
    sd=dom(e['from'])
    for b,real in BRANDS.items():
        if b in (e['from_name']+' '+e['from']).lower() and sd and sd!=real:
            add('brand','sender',15,'Brand name does not match sender domain','Impersonation often borrows a trusted name.',f"{e['from_name']} <{e['from']}>",'Confirm the sender through a known channel.')
    if re.search(r'support|security|admin|bank|helpdesk|billing',e['from_name'],re.I) and sd in FREE:
        add('free','sender',10,'Official-sounding name on a free mailbox','Organisations rarely send from free mail.',e['from'],'Check the organisation’s real domain.')
    for key,label,pts in(('reply_to','Reply-To',10),('return_path','Return-Path',5)):
        if sd and dom(e[key]) and dom(e[key])!=sd:
            add(key,'sender' if key=='reply_to' else 'header',pts,f'{label} domain differs from sender','Replies or bounces go elsewhere. Mailing services also do this.',e[key],'Verify who owns that domain.')
    auth=auth_results(e['auth'])
    for k,v in auth.items():
        if v in('fail','softfail','permerror'):
            add(k,'auth',10 if k=='dmarc' else 7,f'{k.upper()} {v}','The message did not pass this sender check.',e['auth'],'Verify headers at your mail gateway.')
        elif v!='pass':
            add(k,'auth',2,f'{k.upper()} {v}','Authenticity cannot be confirmed. This alone is weak evidence.',v,'Obtain the original headers.')
    urls=[analyze(u) for u in e['urls']]
    for u in urls:
        for msg in u['findings']:
            pts={'IP ':12,'No ':5,'URL':8,'Pun':12,'"@"':12,'Unu':6,'Top':6,'Cre':5,'Cou':2}[msg[:3]]
            add('u:'+msg,'url',pts,msg,'This pattern is common in deceptive links.',u['url'],'Check the domain in a reputation service. Do not open it.')
    for href,shown in e['links']:
        m=re.search(r'(?:[a-z0-9-]+\.)+[a-z]{2,}',shown.lower())
        if m and href.startswith('http') and domain(m.group())!=analyze(href)['domain']:
            add('mismatch','url',15,'Link text shows a different domain','The visible address hides where the link goes.',f'{shown} -> {href}','Block the destination domain.')
    body=(e['subject']+' '+e['text']).lower()
    for i,pat,pts,title in(('urgent',r'urgent|immediately|within 24 hours|suspended|act now|final notice',7,'Urgent or pressuring language'),
      ('creds',r'verify your (account|identity)|confirm your password|reset your password|log ?in to|sign in to|one.time password|\botp\b',10,'Request involving credentials'),
      ('money',r'gift card|wire transfer|you have won|lottery|crypto',7,'Money or prize lure')):
        if m:=re.search(pat,body):
            add(i,'language',pts,title,'Manipulative wording pushes people to act before checking.',body[max(0,m.start()-40):m.end()+40],'Confirm the request independently.')
    if e['form']: add('form','header',6,'Form or script inside the email HTML','Can collect data or run code.','HTML body','Inspect the HTML source safely.')
    if e['received']==[] : add('norecv','header',2,'No Received headers','Delivery path cannot be traced. Normal for pasted text.','none','Upload the original .eml.')
    for a in e['files']:
        risky=re.search(r'\.(exe|scr|js|vbs|bat|cmd|iso|lnk|html?|zip|docm|xlsm)$',a['name'],re.I)
        if risky: add('att:'+a['name'],'attachment',10,'Risky attachment type','This type can carry malware or a fake login page. Content was not scanned.',a['name'],'Submit to a sandbox. Do not open.')
    total,level,F,cats=score(F)
    present=sum(v!='not present' for v in auth.values())+bool(e['received'])+bool(e['from'])
    e.pop('text'); e.pop('links')
    return {**e,'score':total,'level':level,'confidence':'High' if present>=4 else 'Medium' if present>=2 else 'Low',
      'findings':F,'categories':cats,'auth_status':auth,'url_results':urls,
      'actions':['Do not click links or open attachments','Verify the sender out of band','Report and quarantine the message'] if total>=40 else ['Stay cautious and verify unexpected requests'],
      'disclaimer':'Heuristic analysis. Indicators are not proof of phishing and a low score does not prove safety.'}

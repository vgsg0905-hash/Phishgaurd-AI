import io, csv
from xml.sax.saxutils import escape
from reportlab.platypus import SimpleDocTemplate, Paragraph
from reportlab.lib.styles import getSampleStyleSheet
def pdf(r):
    b=io.BytesIO(); s=getSampleStyleSheet(); story=[]
    def p(t,st='BodyText'): story.append(Paragraph(escape(str(t)),s[st]))
    p('PHISHGUARD AI Investigation Report','Title')
    for k,v in(('Investigation ID',r['id']),('Time (UTC)',r['ts']),('From',r['from']),('To',r['to']),('Subject',r['subject']),('Message-ID',r['message_id']),('Risk',f"{r['score']}/100 {r['level']}"),('Evidence confidence',r['confidence']),('Authentication',r['auth_status']),('Analyst notes',r['notes'])): p(f'{k}: {v}')
    p('Indicators','Heading2')
    for f in r['findings']:
        p(f"{f['title']} (+{f['contribution']}, {f['severity']})",'Heading4'); p(f['why']); p('Evidence: '+f['evidence']); p('Next: '+f['next'])
    p('URL findings','Heading2')
    for u in r['url_results']: p(f"{u['url']}: {', '.join(u['findings']) or 'no static indicators'}")
    p('Recommended actions','Heading2')
    for a in r['actions']: p(a)
    p(r['disclaimer'])
    SimpleDocTemplate(b,title='PhishGuard report').build(story); return b.getvalue()
def to_csv(r):
    b=io.StringIO(); w=csv.writer(b); w.writerow(['id','title','severity','points','evidence'])
    safe=lambda v:"'"+v if str(v)[:1] in('=','+','-','@','\t','\r') else v
    for f in r['findings']: w.writerow([safe(x) for x in(r['id'],f['title'],f['severity'],f['contribution'],f['evidence'])])
    return b.getvalue()

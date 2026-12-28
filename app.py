import logging, os, time
from collections import defaultdict
from flask import Flask, request, jsonify, Response
import database as db, report_generator as rep
from phishing_detector import detect
from url_analyzer import analyze
app=Flask(__name__,static_folder='static')
app.config['MAX_CONTENT_LENGTH']=2*1024*1024
app.config['SEND_FILE_MAX_AGE_DEFAULT']=0
logging.basicConfig(level=logging.INFO); hits=defaultdict(list)
err=lambda m,c=400:(jsonify(error=m),c)
@app.before_request
def limit():
    if request.method!='GET':
        now=time.time(); h=hits[request.remote_addr]; h[:]=[t for t in h if now-t<60]; h.append(now)
        if len(h)>30: return err('Rate limit reached. Wait a minute.',429)
@app.after_request
def headers(r):
    r.headers['X-Content-Type-Options']='nosniff'; r.headers['X-Frame-Options']='DENY'; return r
@app.errorhandler(413)
def big(e): return err('File is over 2 MB.',413)
@app.get('/')
def index(): return app.send_static_file('index.html')
@app.get('/api/health')
def health(): return jsonify(status='ok')
@app.post('/api/analyze')
def api_analyze():
    d=request.get_json(silent=True) if request.is_json else request.form
    if not isinstance(d,dict): return err('Invalid request.')
    f=request.files.get('file')
    if f and f.filename:
        if not f.filename.lower().endswith('.eml'): return err('Only .eml files are accepted.')
        raw=f.read().decode('utf-8','replace')   # never written to disk
    else: raw=str(d.get('raw','')); 
    headers_=str(d.get('headers','')).strip()
    if headers_: raw=headers_+'\n'+('' if ':' in raw.split('\n')[0] else '\n')+raw
    if not raw.strip(): return err('Paste email content or choose an .eml file.')
    try: r=detect(raw,str(d.get('sender',''))[:320],str(d.get('subject',''))[:500])
    except Exception:
        logging.exception('analysis failed'); return err('Could not parse this email.')
    i=db.save(r); logging.info('analysis %s score %s',i,r['score'])
    return jsonify(db.get(i))
@app.post('/api/analyze-url')
def api_url():
    u=str((request.get_json(silent=True) or {}).get('url','')).strip()
    return jsonify(analyze(u)) if 0<len(u)<=2048 else err('Enter a URL.')
@app.get('/api/dashboard')
def dashboard():
    h=db.history(); n=len(h); levels={}
    for x in h: levels[x['level']]=levels.get(x['level'],0)+1
    return jsonify(total=n,phishing=sum(x['score']>=60 for x in h),safe=sum(x['score']<20 for x in h),
      critical=sum(x['score']>=80 for x in h),average=round(sum(x['score'] for x in h)/n) if n else 0,levels=levels,recent=h[:20])
@app.get('/api/intel')
def intel():
    out={}
    for h in db.history():
        for u in db.get(h['id'])['url_results']:
            d=out.setdefault(u['domain'] or u['url'],{'domain':u['domain'] or u['url'],'urls':set(),'cases':set(),'findings':set(),'score':0,'ip':u['ip']})
            d['urls'].add(u['url']); d['cases'].add(h['id']); d['findings'].update(u['findings']); d['score']=max(d['score'],u['score'])
    return jsonify(sorted(({k:sorted(v) if isinstance(v,set) else v for k,v in d.items()} for d in out.values()),key=lambda d:-d['score']))
@app.get('/api/history')
def history(): return jsonify(db.history())
@app.route('/api/history/<int:i>',methods=['GET','DELETE','PATCH'])
def one(i):
    r=db.get(i)
    if not r: return err('Not found',404)
    if request.method=='DELETE': db.q('DELETE FROM inv WHERE id=?',(i,)); return jsonify(deleted=i)
    if request.method=='PATCH':
        d=request.get_json(silent=True) or {}
        db.q('UPDATE inv SET status=?,notes=?,tags=? WHERE id=?',(str(d.get('status',r['status']))[:20],str(d.get('notes',r['notes']))[:5000],str(d.get('tags',r['tags']))[:200],i)); r=db.get(i)
    return jsonify(r)
@app.get('/api/report/<int:i>')
def report(i):
    r=db.get(i); fmt=request.args.get('format','pdf')
    if not r: return err('Not found',404)
    if fmt=='json': body,mime=jsonify(r).get_data(),'application/json'
    elif fmt=='csv': body,mime=rep.to_csv(r),'text/csv'
    else: fmt,body,mime='pdf',rep.pdf(r),'application/pdf'
    return Response(body,mimetype=mime,headers={'Content-Disposition':f'attachment; filename=phishguard-{i}.{fmt}'})
if __name__=='__main__': app.run('127.0.0.1',int(os.getenv('PORT',5000)))

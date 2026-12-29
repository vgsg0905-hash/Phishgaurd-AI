import io, os, tempfile
os.environ['PHISHGUARD_DB']=tempfile.mktemp()
from app import app
from risk_engine import score
c=app.test_client()
def upload(n): return c.post('/api/analyze',data={'file':(io.BytesIO(open('samples/'+n,'rb').read()),n)}).get_json()
def test_samples():
    assert upload('phishing.eml')['score']>=60
    assert upload('legitimate.eml')['score']<20
def test_no_double_count():
    f={'id':'a','category':'url','points':20}
    assert score([f,f])[0]==20
def test_api_and_reports():
    r=c.post('/api/analyze',json={'raw':'see http://bit.ly/x'}).get_json()
    assert r['urls']==['http://bit.ly/x']
    for f in('pdf','json','csv'): assert c.get(f"/api/report/{r['id']}?format={f}").status_code==200
    assert c.get('/api/dashboard').get_json()['total']>=1 and c.get('/api/history').status_code==200
    assert c.delete(f"/api/history/{r['id']}").status_code==200
    assert c.get(f"/api/history/{r['id']}").status_code==404
def test_validation():
    assert c.post('/api/analyze',json={}).status_code==400
    assert c.post('/api/analyze-url',json={'url':'http://xn--pple-43d.com'}).get_json()['findings']
def test_intel():
    c.post('/api/analyze',json={'raw':'see http://192.0.2.5/login'})
    assert any(d['domain']=='192.0.2.5' for d in c.get('/api/intel').get_json())

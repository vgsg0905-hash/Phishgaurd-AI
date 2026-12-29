import sqlite3, json, os
from datetime import datetime, timezone
PATH=os.getenv('PHISHGUARD_DB') or ('/tmp/phishguard.db' if os.getenv('VERCEL') else 'phishguard.db')
def q(sql,args=()):
    c=sqlite3.connect(PATH); c.row_factory=sqlite3.Row
    try:
        with c:
            c.execute('CREATE TABLE IF NOT EXISTS inv(id INTEGER PRIMARY KEY AUTOINCREMENT,ts TEXT,subject TEXT,sender TEXT,score INT,level TEXT,status TEXT,notes TEXT,tags TEXT,data TEXT)')
            cur=c.execute(sql,args)
            return [dict(r) for r in cur.fetchall()],cur.lastrowid,cur.rowcount
    finally: c.close()
def save(r):
    return q("INSERT INTO inv(ts,subject,sender,score,level,status,notes,tags,data) VALUES(?,?,?,?,?,'Open','','',?)",
      (datetime.now(timezone.utc).isoformat(timespec='seconds'),r['subject'],r['from'],r['score'],r['level'],json.dumps(r)))[1]
def get(i):
    rows=q('SELECT * FROM inv WHERE id=?',(i,))[0]
    if rows:
        r=rows[0]; return {**json.loads(r.pop('data')),**r}
def history():
    return q('SELECT id,ts,subject,sender,score,level,status,tags FROM inv ORDER BY id DESC')[0]

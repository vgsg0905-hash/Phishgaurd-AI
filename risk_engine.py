# Category caps (configurable). They total 100.
WEIGHTS={'sender':20,'url':25,'auth':20,'language':15,'header':10,'attachment':10}
def score(findings, weights=WEIGHTS):
    used={};seen=set();out=[]
    for f in findings:
        if f['id'] in seen: continue
        seen.add(f['id']); c=f['category']
        pts=min(f['points'],weights[c]-used.get(c,0)); used[c]=used.get(c,0)+pts
        out.append({**f,'contribution':pts})
    total=round(100*sum(used.values())/sum(weights.values()))
    level=['LOW RISK','GUARDED','MEDIUM RISK','HIGH RISK','CRITICAL'][min(total//20,4)]
    return total,level,out,used

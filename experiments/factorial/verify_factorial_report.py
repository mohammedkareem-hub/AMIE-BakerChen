"""Audit a report without DICOM data. Optionally compare normalized hashes to R1-6."""
import argparse,json,math,statistics,hashlib
from collections import defaultdict
from pathlib import Path
from run_factorial_ablation import CELLS,FACTORS,METRICS,frozen,summarize,ROOT,sha

def main():
    p=argparse.ArgumentParser();p.add_argument('report',type=Path);p.add_argument('--prior-baseline-report',type=Path);a=p.parse_args();r=json.loads(a.report.read_text())
    assert r['completed'] and r['pass_'] and r['algorithm']=='AMIE-BakerChen-Q64-v3'
    assert r['source_sha256']==frozen();assert r['harness_sha256']=={n:sha((ROOT/n).read_bytes()) for n in ('factorial_engine.py','run_factorial_ablation.py')}
    groups=defaultdict(list)
    for q in r['rows']:
        groups[q['name']].append(q); c=q['cell'];assert c in CELLS
        assert q['exact'] and q['modified_exact'] and q['inner_tamper_rejected'] and q['context_changed']==(c[4]=='1')
        assert math.prod(q['shape'])==q['logical_bytes'] and math.prod(q['cipher_shape'])==q['cipher_bytes']
        assert 1<=q['changed_bytes']<=q['cipher_bytes'] and math.isclose(q['npcr_percent'],100*q['changed_bytes']/q['cipher_bytes'],abs_tol=1e-12)
        if c[2:]=='000': assert q['changed_bytes']==1
        assert 0<=q['uaci_percent']<=100 and 0<=q['entropy']<=8.00000000001 and 0<=q['mean_abs_corr']<=1 and q['reduced_chi_square']>=0 and q['encrypt_s']>0 and q['decrypt_s']>0
    count=2 if r['scope']=='synthetic smoke' else 100
    assert len(groups)==count and len(r['rows'])==count*32
    assert set(groups)=={f'image_{i:03d}' for i in range(1,count+1)}
    for g in groups.values():
        assert len(g)==32 and {q['cell'] for q in g}==set(CELLS) and {q['order'] for q in g}==set(range(1,33))
        for k in ('input_sha256','logical_bytes','cipher_bytes','shape','cipher_shape'): assert all(q[k]==g[0][k] for q in g)
    cells,effects=summarize(r['rows'])
    assert len(cells)==len(r['cell_summary']) and len(effects)==len(r['paired_effects'])
    def compare(x,y):
        if isinstance(x,list): return isinstance(y,list) and len(x)==len(y) and all(compare(u,v) for u,v in zip(x,y))
        if isinstance(x,dict): return x.keys()==y.keys() and all(compare(x[k],y[k]) for k in x)
        if isinstance(x,float): return math.isclose(x,y,rel_tol=1e-9,abs_tol=1e-10)
        return x==y
    assert compare(cells,r['cell_summary']) and compare(effects,r['paired_effects'])
    if a.prior_baseline_report:
        old=json.loads(a.prior_baseline_report.read_text()); oldh={q['name']:q['input_sha256'] for q in old['rows'] if q['method']=='AMIE-Q64' and q['profile']=='main'}; assert oldh=={n:g[0]['input_sha256'] for n,g in groups.items()}
    print(f'PASS: {len(r["rows"])} cells, {2*len(r["rows"])} recoveries, {len(r["rows"])} negative controls, {len(cells)} cell summaries, {len(effects)} paired effects; source and harness hashes match.')
if __name__=='__main__': main()

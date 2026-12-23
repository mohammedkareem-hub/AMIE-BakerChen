"""Independent checks of paired report completeness and primary aggregates (not rerun)."""
import argparse, collections, hashlib, json, math, statistics
from pathlib import Path
ROOT=Path(__file__).resolve().parent
METHODS={'AMIE-Q64','AES-256-GCM'}
MANDATORY={'dicom-prefix','context','metadata_nonce','ciphertext','tag','wrong_key','trailing_bytes','immediate_replay','reopen_replay'}
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def main():
    a=argparse.ArgumentParser();a.add_argument('report',type=Path);args=a.parse_args();r=json.loads(args.report.read_text(encoding='utf-8'))
    assert r['completed'] is True and r['pass_'] is True and r['algorithm']=='AMIE-BakerChen-Q64-v3' and r['baseline']=='AES-256-GCM-Native-v1'
    frozen=json.loads((ROOT/'frozen_source_sha256.json').read_text());assert r['source_sha256']==frozen
    for n,h in frozen.items():assert sha(ROOT/'source'/n)==h,n
    for n,h in r['new_source_sha256'].items():assert sha(ROOT/n)==h,n
    assert set(r['new_source_sha256'])=={'run_matched_aead.py','matched_aead.py','aead-go/main.go','aead-go/go.mod'}
    smoke=r['scope']=='synthetic smoke';jobs={('SYN','fixture.dcm')} if smoke else {(m,('image' if m=='MR' else 'ct')+f'_{i:03d}.dcm') for m in ('MR','CT') for i in range(1,101)}
    assert smoke or (r['manifest_verified'] is True and r['layout_diagnostic'] is False)
    rows=r['rows'];n=r['repeats'];by={};assert r['measured_roundtrips']==len(rows)==len(jobs)*n*2
    for x in rows:
        k=(x['modality'],x['name'],x['repeat'],x['method']);assert k not in by;by[k]=x
        assert x['exact'] is True and x['matched_clear_fields'] is True
        assert x['pixel_bytes']>0 and x['original_bytes']>=x['pixel_bytes'] and x['package_bytes']>x['pixel_bytes']
        for t in ('sender_s','receiver_s','roundtrip_s','application_elapsed_s','auth_process_s','full_process_s','reserve_s','commit_s'):assert math.isfinite(x[t]) and x[t]>0
        assert math.isclose(x['roundtrip_s'],x['sender_s']+x['receiver_s'],rel_tol=1e-12) and x['application_elapsed_s']>=x['roundtrip_s']
        if x['method']=='AES-256-GCM':assert x['single_open_exact'] is True and x['single_open_receiver_s']>0 and math.isclose(x['single_open_roundtrip_s'],x['sender_s']+x['single_open_receiver_s'],rel_tol=1e-12)
    assert set(by)=={(mod,name,i,m) for mod,name in jobs for i in range(1,n+1) for m in METHODS}
    for mod,name in jobs:
        b=[by[mod,name,i,m] for i in range(1,n+1) for m in METHODS]
        assert len({(x['pixel_bytes'],x['original_bytes']) for x in b})==1
        for m in METHODS:assert len({x['package_bytes'] for x in b if x['method']==m})==1
    security=r['security'];assert len(security)==2*len(jobs)
    assert {(x['modality'],x['name'],x['method']) for x in security}=={(m,n,s) for m,n in jobs for s in METHODS}
    count=0
    for x in security:
        assert x['python_exact'] is True and x['go_exact'] is True
        c=x['controls'];names={v['test'] for v in c};assert len(names)==len(c) and names in (MANDATORY,MANDATORY|{'dicom-suffix'})
        for v in c:
            assert v['passed'] is True
            want='replay' if v['test'].endswith('replay') else ('FAIL: trailing bytes after 7th frame' if x['method']=='AMIE-Q64' else 'FAIL: trailing/empty') if v['test']=='trailing_bytes' else ('FAIL: outer HMAC authentication failed' if x['method']=='AMIE-Q64' else 'FAIL: GCM authentication failed')
            assert v['reason']==want
        count+=len(c)
    assert count==r['negative_controls'] and r['python_positive_controls']==r['go_positive_controls']==len(security) and r['aes_single_open_measured']==len(jobs)*n
    main=[x for x in r['summary'] if 'method' in x];assert len(main)==2*len({m for m,_ in jobs})
    for s in main:
        mod,method=s['modality'],s['method'];names=[name for m,name in sorted(jobs) if m==mod];v=[[by[mod,name,i,method] for i in range(1,n+1)] for name in names]
        assert s['images']==len(v) and s['executions']==len(v)*n
        for k in ('pixel_bytes','original_bytes','package_bytes'):assert s[k]==sum(x[0][k] for x in v)
        assert math.isclose(s['storage_overhead_percent'],100*(s['package_bytes']/s['original_bytes']-1),rel_tol=1e-10,abs_tol=1e-12)
        for k in ('sender_s','receiver_s','roundtrip_s','application_elapsed_s'):
            times=[sum(x[k] for x in b)/n for b in v]
            assert math.isclose(s[k+'_mean'],sum(times)/len(times),rel_tol=1e-10)
            assert math.isclose(s[k+'_pixel_MB_s'],s['pixel_bytes']/1e6/sum(times),rel_tol=1e-10)
    print(f'PASS: {len(rows)} measured records, {count} negative controls, {len(security)} paired Python/Go security records; source and main throughput aggregates verified.')
if __name__=='__main__':main()

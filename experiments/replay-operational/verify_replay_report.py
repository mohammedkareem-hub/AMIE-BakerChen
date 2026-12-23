"""Check report structure and expected outcomes independently of test runner."""
import hashlib,json,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parent
def sha(p): return hashlib.sha256(p.read_bytes()).hexdigest()
def check(x,msg):
    if not x: raise ValueError(msg)
r=json.loads(Path(sys.argv[1]).read_text(encoding='utf-8'))
check(r['algorithm']=='AMIE-BakerChen-Q64-v3','algorithm')
check(type(r['smoke']) is bool,'smoke flag')
rounds,workers,reps=(2,4,1) if r['smoke'] else (10,8,3)
check((r['race_rounds'],r['workers_per_race'],r['crash_repetitions'])==(rounds,workers,reps),'design')
expected={}
for i in range(1,rounds+1):
    expected[f'race_{i:02}']={'delivered':1,'duplicate':workers-1,'state':[1,'accepted']}
    expected[f'restart_{i:02}']='duplicate'
for i in range(1,reps+1):
    for phase,code,state,retry in [('before_reserve',71,[0,None],'delivered'),
        ('after_reserve',72,[1,'pending'],'duplicate'),('before_commit',73,[1,'pending'],'duplicate'),
        ('after_commit',74,[1,'accepted'],'duplicate'),('uncommitted_insert',75,[0,None],'delivered')]:
        expected[f'{phase}_{i}']={'exit':code,'state':state,'retry':retry}
expected.update(tamper_rejection='ReceiverVerificationError',wrong_key_rejection='ReceiverVerificationError',
    no_poisoning=0,valid_after_invalid=1,capacity_new_key='CacheCapacityExceeded',
    capacity_duplicate='CacheCapacityExceeded',capacity_no_eviction=1,namespace_isolation=2,
    old_namespace_retained='ReplayDetectedError',missing_db='CacheStateUnavailable',
    missing_marker='CacheStateUnavailable',wrong_receiver='CacheStateUnavailable',
    wrong_instance='CacheStateUnavailable',corrupt_database='CacheCorruptError',
    before_rollback_duplicate='duplicate',rollback_with_trusted_floor='CacheStateUnavailable',
    rollback_without_floor='delivered',independent_db_1='delivered',independent_db_2='delivered')
rows=r['checks']
check(len(rows)==len(expected) and len({x['name'] for x in rows})==len(expected),'unique checks')
for x in rows:
    check(x['name'] in expected and x['actual']==expected[x['name']] and x['expected']==expected[x['name']] and x['pass_'] is True,x['name'])
frozen=json.loads((ROOT/'frozen_source_sha256.json').read_text())
check(r['source_sha256']==frozen and r['frozen_source_count']==len(frozen),'source manifest')
check(all(sha(ROOT/'source'/n)==h for n,h in frozen.items()),'actual source')
check(r['harness_sha256']==sha(ROOT/'run_replay_operational.py'),'harness')
check(r['wrapper_sha256']==sha(ROOT/'source/replay-receiver/real_go_receiver_with_replay.py'),'wrapper')
check(r['fixture_sha256']==[sha(ROOT/d/'synthetic_128x128.amiedcm') for d in ('synthetic','synthetic_second')],'fixtures')
check(r['pass_'] is True,'overall')
print(f'PASS: {len(rows)} operational checks, design and frozen source verified.')

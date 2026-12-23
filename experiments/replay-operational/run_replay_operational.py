"""R2-5 research-only operational replay tests on fabricated public fixtures."""
import argparse, hashlib, json, os, platform, shutil, sqlite3, subprocess, sys, tempfile, time
from pathlib import Path
ROOT=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT/'source/replay-receiver'))
import real_go_receiver_with_replay as receiver
from hardened_replay_cache import (HardenedReplayCache as Cache, replay_key_namespace,
    ReplayDetectedError, CacheCapacityExceeded, ReplayCacheError, CacheStateUnavailable)
RID='R25-test-receiver'
def sha(x): return hashlib.sha256(x).hexdigest()
def require(ok,msg):
    if not ok: raise RuntimeError(msg)
def fixture(second=False):
    d=ROOT/('synthetic_second' if second else 'synthetic')
    meta=json.loads((d/'synthetic_128x128_test_vector.json').read_text())
    blob=(d/'synthetic_128x128.amiedcm').read_bytes()
    original=(d/'synthetic_128x128_original.dcm').read_bytes()
    require(meta['synthetic_only'] is True,'not synthetic')
    require(sha(blob)==meta['expected_hashes']['serialized_package_sha256'],'fixture blob')
    require(sha(original)==meta['expected_hashes']['original_dicom_sha256'],'fixture original')
    key=bytes.fromhex(meta['validation_master_key_hex'])
    nonce=bytes.fromhex(meta['validation_session_nonce_hex'])
    return blob,key,nonce,original
def integrity():
    expected=json.loads((ROOT/'frozen_source_sha256.json').read_text())
    require(all(sha((ROOT/'source'/n).read_bytes())==h for n,h in expected.items()),'frozen source mismatch')
    for line in (ROOT/'SHA256SUMS.txt').read_text().splitlines():
        h,n=line.split('  ',1)
        require(sha((ROOT/n).read_bytes())==h,'archive mismatch '+n)
    return len(expected)
def receive(db,binary,second=False,mutation=False,wrong=False):
    blob,key,nonce,original=fixture(second)
    if mutation: blob=blob[:-1]+bytes([blob[-1]^1])
    if wrong: key=bytes([key[0]^1])+key[1:]
    out=receiver.receive_with_persistent_replay_protection(raw_package=blob,
        public_validation_key=key,go_receiver_binary=binary,cache=db,
        expected_original_sha256=sha(original))
    require(out.recovered_dicom==original and out.authentication_verified_before_reservation,'bad recovery')
    return out
def provision(path,cap=100):
    path.parent.mkdir(parents=True,exist_ok=True)
    with Cache.provision(path,receiver_id=RID,max_entries=cap): pass
def open_db(path,**kw): return Cache.open(path,receiver_id=RID,**kw)
def state(path):
    _,key,nonce,_=fixture()
    with open_db(path) as c:
        return c.count_entries(),c.get_state(key_namespace=replay_key_namespace(key),nonce=nonce)
def expect_error(fn,cls):
    try: fn()
    except cls as exc: return type(exc).__name__
    raise RuntimeError('unexpected acceptance')
def worker(args):
    dbpath=Path(args.db); binary=Path(args.binary)
    phase=args.phase
    with open_db(dbpath) as c:
        if args.gate:
            gate=Path(args.gate)
            (gate.parent/(gate.name+'.'+str(os.getpid())+'.ready')).touch()
            end=time.monotonic()+60
            while not gate.exists():
                if time.monotonic()>end: raise RuntimeError('gate timeout')
                time.sleep(.01)
        orig_reserve=c.reserve; orig_mark=c.mark_accepted
        if phase=='before_reserve':
            def reserve(**kw): os._exit(71)
            c.reserve=reserve
        elif phase=='after_reserve':
            def reserve(**kw): orig_reserve(**kw); os._exit(72)
            c.reserve=reserve
        elif phase=='before_commit':
            def mark(**kw): os._exit(73)
            c.mark_accepted=mark
        elif phase=='after_commit':
            def mark(**kw): orig_mark(**kw); os._exit(74)
            c.mark_accepted=mark
        elif phase=='uncommitted_insert':
            blob,key,nonce,_=fixture()
            c.connection.execute('BEGIN IMMEDIATE')
            c.connection.execute("INSERT INTO replay_nonces VALUES(?,?,'pending',?,?)",
                                 (replay_key_namespace(key),nonce.hex(),sha(blob),int(time.time())))
            os._exit(75)
        try: receive(c,binary); result='delivered'
        except ReplayDetectedError: result='duplicate'
        print(json.dumps({'outcome':result}),flush=True)
def main(args):
    count=integrity()
    checks=[]
    def record(name,actual,expected):
        checks.append(dict(name=name,actual=actual,expected=expected,pass_=actual==expected))
        require(actual==expected,name+' mismatch: '+str(actual))
        print(name,'PASS',flush=True)
    with tempfile.TemporaryDirectory(prefix='r25-') as td:
        base=Path(td);binary=base/('amie-go.exe' if os.name=='nt' else 'amie-go')
        subprocess.run(['go','build','-o',str(binary),'.'],cwd=ROOT/'source/go-receiver',check=True,timeout=180)
        env=dict(os.environ);env.update(TMP=str(base),TEMP=str(base),TMPDIR=str(base))
        def start(path,phase='normal',gate=None):
            cmd=[sys.executable,'-S',str(Path(__file__).resolve()),'--worker','--db',str(path),'--binary',str(binary),'--phase',phase]
            if gate: cmd+=['--gate',str(gate)]
            return subprocess.Popen(cmd,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,env=env)
        def finish(proc,code=0):
            try: out,err=proc.communicate(timeout=120)
            except subprocess.TimeoutExpired: proc.kill(); proc.communicate(); raise
            require(proc.returncode==code,'worker exit '+str(proc.returncode)+': '+err[-500:])
            return json.loads(out)['outcome'] if code==0 else proc.returncode
        # Real Go integration, independent processes, one shared local DB.
        rounds=2 if args.smoke else 10
        workers=4 if args.smoke else 8
        for r in range(rounds):
            db=base/f'race-{r}'/'cache.db';provision(db);gate=db.parent/'start'
            procs=[start(db,gate=gate) for _ in range(workers)]
            try:
                end=time.monotonic()+60
                while len(list(gate.parent.glob('start.*.ready')))<workers:
                    require(time.monotonic()<end and all(x.poll() is None for x in procs),'worker readiness')
                    time.sleep(.02)
                gate.touch()
                outcomes=[finish(x) for x in procs]
            finally:
                for x in procs:
                    if x.poll() is None: x.kill();x.communicate()
            record(f'race_{r+1:02}',dict(delivered=outcomes.count('delivered'),duplicate=outcomes.count('duplicate'),state=list(state(db))),
                   dict(delivered=1,duplicate=workers-1,state=[1,'accepted']))
            record(f'restart_{r+1:02}',finish(start(db)),'duplicate')
        # Abrupt child termination at four wrapper boundaries plus a direct
        # uncommitted SQLite transaction control (not a power-loss simulation).
        repetitions=1 if args.smoke else 3
        for r in range(repetitions):
            for phase,code,st,retry in [
                ('before_reserve',71,[0,None],'delivered'),
                ('after_reserve',72,[1,'pending'],'duplicate'),
                ('before_commit',73,[1,'pending'],'duplicate'),
                ('after_commit',74,[1,'accepted'],'duplicate'),
                ('uncommitted_insert',75,[0,None],'delivered')]:
                db=base/f'{phase}-{r}'/'cache.db';provision(db)
                exitcode=finish(start(db,phase),code)
                actual=list(state(db)); retry_out=finish(start(db))
                record(f'{phase}_{r+1}',dict(exit=exitcode,state=actual,retry=retry_out),
                       dict(exit=code,state=st,retry=retry))
        # Invalid packages must not reserve; verify by subsequent real delivery.
        db=base/'poison'/'cache.db';provision(db)
        with open_db(db) as c:
            record('tamper_rejection',expect_error(lambda:receive(c,binary,mutation=True),receiver.ReceiverVerificationError),'ReceiverVerificationError')
            record('wrong_key_rejection',expect_error(lambda:receive(c,binary,wrong=True),receiver.ReceiverVerificationError),'ReceiverVerificationError')
            record('no_poisoning',c.count_entries(),0)
            receive(c,binary);record('valid_after_invalid',c.count_entries(),1)
        # Capacity is global across namespaces. At full capacity reserve checks
        # capacity before duplicate identity; both fail closed.
        db=base/'capacity'/'cache.db';provision(db,1)
        with open_db(db) as c:
            receive(c,binary)
            record('capacity_new_key',expect_error(lambda:receive(c,binary,second=True),CacheCapacityExceeded),'CacheCapacityExceeded')
            record('capacity_duplicate',expect_error(lambda:receive(c,binary),CacheCapacityExceeded),'CacheCapacityExceeded')
            record('capacity_no_eviction',c.count_entries(),1)
        # Direct state-level namespace test; no claim of key manager implementation.
        db=base/'namespace'/'cache.db';provision(db,3)
        blob,key,nonce,_=fixture();_,key2,_,_=fixture(True)
        with open_db(db) as c:
            for k in (key,key2):
                ns=replay_key_namespace(k); c.reserve(key_namespace=ns,nonce=nonce,package_fingerprint=sha(blob));c.mark_accepted(key_namespace=ns,nonce=nonce)
            record('namespace_isolation',c.count_entries(),2)
            record('old_namespace_retained',expect_error(lambda:c.reserve(key_namespace=replay_key_namespace(key),nonce=nonce,package_fingerprint=sha(blob)),ReplayDetectedError),'ReplayDetectedError')
        # State disappearance and identity mismatch, on disposable test copies.
        for mode in ('db','marker'):
            db=base/f'missing-{mode}'/'cache.db';provision(db)
            (db if mode=='db' else db.with_name(db.name+'.identity')).unlink()
            record('missing_'+mode,expect_error(lambda:open_db(db),CacheStateUnavailable),'CacheStateUnavailable')
        db=base/'identity'/'cache.db';provision(db)
        record('wrong_receiver',expect_error(lambda:Cache.open(db,receiver_id='different'),CacheStateUnavailable),'CacheStateUnavailable')
        record('wrong_instance',expect_error(lambda:open_db(db,expected_instance_uuid='0'*32),CacheStateUnavailable),'CacheStateUnavailable')
        db=base/'corrupt'/'cache.db';provision(db);db.write_bytes(b'not sqlite')
        record('corrupt_database',expect_error(lambda:open_db(db),ReplayCacheError),'CacheCorruptError')
        # Backup snapshot via sqlite3 backup API. Replay accepted after stale
        # restore without a newer independently trusted floor: expected limitation.
        db=base/'rollback'/'cache.db';provision(db)
        backup=base/'snapshot.db'
        with open_db(db) as c:
            dst=sqlite3.connect(backup)
            try: c.connection.backup(dst)
            finally: dst.close()
            inst=c.instance_uuid
            receive(c,binary);floor=c.count_entries()
        record('before_rollback_duplicate',finish(start(db)),'duplicate')
        # No live connections. Replace all DB state with a coherent earlier snapshot.
        for suffix in ('-wal','-shm'):
            side=Path(str(db)+suffix)
            if side.exists(): side.unlink()
        shutil.copyfile(backup,db)
        record('rollback_with_trusted_floor',expect_error(lambda:open_db(db,trusted_minimum_records=floor,expected_instance_uuid=inst),CacheStateUnavailable),'CacheStateUnavailable')
        record('rollback_without_floor',finish(start(db)),'delivered')
        # Separate receiver databases do not share replay state.
        for i in (1,2):
            db=base/f'independent-{i}'/'cache.db';provision(db)
            record(f'independent_db_{i}',finish(start(db)),'delivered')
    report=dict(algorithm='AMIE-BakerChen-Q64-v3',platform=platform.platform(),python=sys.version,
        sqlite=sqlite3.sqlite_version,go=subprocess.check_output(['go','version'],text=True).strip(),
        smoke=args.smoke,frozen_source_count=count,
        source_sha256=json.loads((ROOT/'frozen_source_sha256.json').read_text()),
        harness_sha256=sha(Path(__file__).read_bytes()),
        wrapper_sha256=sha((ROOT/'source/replay-receiver/real_go_receiver_with_replay.py').read_bytes()),
        fixture_sha256=[sha(fixture(False)[0]),sha(fixture(True)[0])],
        race_rounds=rounds,workers_per_race=workers,
        crash_repetitions=repetitions,checks=checks,pass_=all(x['pass_'] for x in checks),
        scope='synthetic public fixtures; local process exits; no OS/power loss or distributed delivery')
    Path(args.report).write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
    print(f'PASS: {len(checks)} operational checks; report: {args.report}')
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--smoke',action='store_true');p.add_argument('--report',default='R25_Report.json')
    p.add_argument('--worker',action='store_true');p.add_argument('--db');p.add_argument('--binary');p.add_argument('--phase',default='normal');p.add_argument('--gate')
    a=p.parse_args()
    if a.worker: worker(a)
    else: main(a)

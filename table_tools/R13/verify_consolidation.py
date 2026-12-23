"""Offline audit of archived report records, not a rerun of the cipher."""
import json, hashlib, collections, pathlib, argparse
R=pathlib.Path(__file__).resolve().parent
E=R/'evidence'
def load(n): return json.loads((E/n).read_text(encoding='utf-8'))
def norm(d): return {k.replace('\\','/'):v for k,v in d.items()}
def count(xs): return dict(collections.Counter(xs))
def sha(p): return hashlib.sha256(p.read_bytes()).hexdigest()
def main():
    w,l,m,f,q=[load(n) for n in ('Windows_Q64_Security_Report.json','Linux_Q64_Security_Report.json','Windows_Q64_Medical_Security_Report.json','Windows_Q64_Full_Report.json','paired_regression.json')]
    algorithm='AMIE-BakerChen-Q64-v3'
    synthetic=[]
    for d in (w,l):
        assert d['algorithm']==algorithm and d['completed'] and d['pass']
        a,b=d['mutation_cases'],d['replay_cases']
        assert len(a)==1693 and len(b)==80
        h={c['sha256'] for c in a}; h2={c['sha256'] for c in b}
        assert len(h)==1574 and len(h2)==80 and h2<=h
        assert all(c['passed'] and c['status']=='rejected' and c['returncode']==1 and not c['recovered_file_exists'] for c in a)
        assert all(c['passed'] and c['status']=='rejected' and c['cache_entries']==0 and c['overlap_mutation_suite'] for c in b)
        assert all(d[k] for k in ('valid_reference_exact','replay_valid_delivery_exact','replay_duplicate_rejected'))
        assert count(c['rejection_path'] for c in a)=={'outer_hmac':1105,'other_receiver_rejection':588}
        synthetic.append({'platform':d['platform'],'mutation_negative':len(a),'malformed_replay_negative':len(b),'valid_controls':2,'duplicate_replay_control_negative':1,'unique_negative_mutation_bytes':len(h),'paths':count(c['rejection_path'] for c in a),'categories':count(c['category'] for c in a)})
    assert w['fixture_sha256']==l['fixture_sha256']
    assert [(c['case_id'],c['sha256'],c['category'],c['rejection_path'],c['passed']) for c in w['mutation_cases']]==[(c['case_id'],c['sha256'],c['category'],c['rejection_path'],c['passed']) for c in l['mutation_cases']]
    assert [(c['sha256'],c['passed']) for c in w['replay_cases']]==[(c['sha256'],c['passed']) for c in l['replay_cases']]
    src=norm(m['source_sha256'])
    assert len(src)==36 and src==norm(w['source_sha256'])==norm(l['source_sha256'])
    fs=norm(f['source_hashes']); fs.update({'go-receiver/'+k:v for k,v in norm(f['go_source_hashes']).items()})
    assert len(fs)==30 and all(src[k]==v for k,v in fs.items())
    assert m['coefficient_sha256']==f['coefficient_sha256']==f['go_coefficient_sha256']
    assert m['algorithm']==f['algorithm']==algorithm and m['completed'] and m['pass']
    expected={('MR',f'image_{i:03}.dcm') for i in range(1,101)}|{('CT',f'ct_{i:03}.dcm') for i in range(1,101)}
    for records in (m['preflight'],m['results'],f['preflight'],f['results']):
        assert len(records)==200 and {(r['modality'],r['name']) for r in records}==expected
    assert all(r['manifest_match'] for d in (m,f) for r in d['preflight'])
    assert all(r['pass'] and all(r[k] for k in ('python_exact','serialization_exact','go_inner_hmac','go_outer_hmac','go_exact')) for r in f['results'])
    categories={'wrong_key':'outer','ciphertext':'outer','prefix':'outer','suffix':'outer','inner_tag':'outer','outer_tag':'outer','dicom_context':'outer','amie_metadata':'outer','nonce':'outer','isolated_inner_tag':'inner','isolated_inner_ciphertext':'inner','unsupported_algorithm':'protocol'}
    routes={k:collections.Counter() for k in ('python','go')}
    cats=collections.Counter()
    mh=set(); modified=set(); references=set()
    for r in m['results']:
        assert r['pass'] and r['valid_pass'] and len(r['negative_cases'])==12
        assert {c['category'] for c in r['negative_cases']}==set(categories)
        ref=r['reference_sha256']; references.add(ref)
        for c in r['negative_cases']:
            cat=c['category']; h=c['package_sha256']; mh.add(h); cats[cat]+=1
            assert c['passed'] and c['expected']==categories[cat]
            assert c['wrong_key']==(cat=='wrong_key')
            assert c['authorized_outer_retag']==(categories[cat]=='inner')
            if cat=='wrong_key': assert h==ref
            else:
                assert h!=ref; modified.add(h)
            for k in routes:
                assert c[k]['status']==categories[cat] and not c[k]['recovered']
                routes[k][c[k]['status']]+=1
            assert c['go']['returncode']==1
        for k in routes:
            v=r['valid'][k]
            assert v['status']=='accepted' and all(v[x] for x in ('recovered','exact','inner_verified','outer_verified'))
        rr=r['replay']
        for cat, status, exact, before, after in [('malformed','outer',False,0,0),('valid','accepted',True,0,1),('immediate','duplicate',False,1,1),('restart','duplicate',False,1,1)]:
            assert rr[cat+'_pass'] and (rr[cat]['status'],rr[cat]['exact'],rr[cat]['before'],rr[cat]['after'])==(status,exact,before,after)
    assert all(v==200 for v in cats.values())
    assert len(mh)==2400 and len(modified)==2200 and len(references)==200 and not modified&references
    sh={c['sha256'] for c in w['mutation_cases']}
    assert not sh&mh
    assert len(q['cases'])==27
    assert all(c['pass_'] and c['python_accept']==c['go_accept']==c['expected_accept'] for c in q['cases'])
    assert sum(c['expected_accept'] for c in q['cases'])==1
    result={'algorithm':algorithm,'scope':'offline audit of report records; no cryptographic re-execution',
    'synthetic':synthetic,'medical':{'images':200,'MR':100,'CT':100,'category_paired_passes':dict(cats),'receiver_negative_routes':{k:dict(v) for k,v in routes.items()},'receiver_negative_executions':4800,'replay_negative_executions':600,'positive_controls':600,'total_executions':6000,'unique_challenge_package_hashes':len(mh),'modified_package_hashes':len(modified),'unchanged_wrong_key_package_hashes':len(references)},
    'selected_negative_campaigns':{'synthetic_mutation':3386,'synthetic_malformed_replay':160,'medical_receiver':4800,'medical_replay':600,'total_passed':8946,'distinct_challenge_package_hashes':len(sh|mh),'cross_campaign_hash_overlap':len(sh&mh)},
    'separate_controls':{'synthetic_positive':4,'synthetic_duplicate_replay_negative':2,'paired_protocol_negative':52,'paired_protocol_positive':2,'paired_distinct_case_labels':27,'paired_byte_hash_overlap':'not established; excluded from distinct-byte count','full_dataset_recovery_cases':200,'full_dataset_receiver_recoveries':400},
    'reported_source_hash_consistency':{'synthetic_and_medical':36,'full_regression_subset':30,'coefficient_hash':m['coefficient_sha256']},
    'input_sha256':{x.name:sha(x) for x in sorted(E.glob('*.json'))},'pass':True}
    (R/'Consolidated_Audit.json').write_text(json.dumps(result,indent=2)+'\n',encoding='utf-8')
    print('PASS: 8946/8946 selected negative executions; 3974 distinct challenge-package hashes; medical 6000/6000.')
if __name__=='__main__':main()

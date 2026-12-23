"""Recalculate CFP9-v2 Tables 5(b) and 6(b); no new timings."""
import csv, statistics as s, json
from pathlib import Path
ROOT=Path(__file__).resolve().parent
def rows(n):
    with (ROOT/"historical"/n).open(newline="") as f: return list(csv.DictReader(f))
def calc(rs,n,padded,t):
    b=[n(r) for r in rs]; c=[padded(r) for r in rs]; sec=[t(r) for r in rs]
    assert len(rs)==100 and len({r["image_name"] for r in rs})==100 and min(sec)>0
    return dict(images=len(rs),logical_bytes=sum(b),padded_bytes=sum(c),mean_s=s.mean(sec),sd_s=s.stdev(sec),logical_weighted_MB_s=sum(b)/sum(sec)/1e6,logical_mean_image_MB_s=s.mean(x/y/1e6 for x,y in zip(b,sec)),padded_mean_image_MB_s=s.mean(x/y/1e6 for x,y in zip(c,sec)))
def main():
    a=rows("ablation_timings.csv"); b=rows("performance_timings.csv"); result=[]
    for v in dict.fromkeys(r["variant"] for r in a):
        rr=[r for r in a if r["variant"]==v]
        for op in ("encryption","decryption"):
            q=calc(rr,lambda r:int(r["original_height"])*int(r["original_width"]),lambda r:int(r["processed_cipher_bytes"]),lambda r:float(r[op+"_wall_sec"]))
            if op=="encryption":
                q["reported_mean_image_cipher_MB_s"]=s.mean(float(r["throughput_mb_s"]) for r in rr)
                assert abs(q["reported_mean_image_cipher_MB_s"]-q["padded_mean_image_MB_s"])<1e-12
            result.append(dict(table="5b",variant=v,operation=op,**q))
    for m in ("serial","parallel8","aes_gcm"):
        for op in ("encryption","decryption"):
            field=m+"_"+op+"_mean_sec"+("_per_op" if m=="aes_gcm" else "")
            q=calc(b,lambda r:int(r["processed_payload_bytes"]),lambda r:int(r["processed_payload_bytes"]),lambda r:float(r[field]))
            q.pop("padded_bytes");q.pop("padded_mean_image_MB_s")
            result.append(dict(table="6b",variant=m,operation=op,**q))
    print(json.dumps(result,indent=2))
if __name__=="__main__": main()

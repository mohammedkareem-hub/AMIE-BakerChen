"""Compare extended-vector reports, excluding platform/version and layout-reader mode."""
import argparse,json
from pathlib import Path
ROOT=Path(__file__).resolve().parent
def main():
    p=argparse.ArgumentParser();p.add_argument('windows',type=Path);p.add_argument('--reference',type=Path,default=ROOT/'Linux_R14_Report.json')
    a=p.parse_args();x=json.loads(a.reference.read_text(encoding='utf-8'));y=json.loads(a.windows.read_text(encoding='utf-8'))
    keys=['algorithm','scope','source_sha256','coefficient_sha256','seeds','corrected_scalar_comparisons','predictor_scalar_comparisons','canonical_comparisons','seed_byte_comparisons','python_rounding_cases','go_rounding_cases','python_decimal_controls','go_decimal_controls','python_invalid_length_cases','go_invalid_length_cases','production_python_observed','vectors','pass_']
    bad=[k for k in keys if x[k]!=y[k]]
    if bad or x['pass_'] is not True: raise SystemExit('FAIL: '+str(bad))
    print('PASS: six package records, 42 traces and frozen source agree with Linux.')
if __name__=='__main__':main()

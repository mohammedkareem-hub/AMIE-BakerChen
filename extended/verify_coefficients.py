"""Regenerate the fixed Q64 coefficient table for audit (requires mpmath)."""
import json
import pathlib
import mpmath as mp

def coeff(dps):
    with mp.workdps(dps):
        a=mp.mpf("0.97")
        h=mp.mpf("0.001")
        S=mp.mpf(2)**64
        def q(x): return str(int(mp.nint(x*S)))
        p=[mp.mpf(i)**a for i in range(102)]
        v=[mp.mpf(i)**(1+a) for i in range(102)]
        return dict(profile="Q64-ABM102-candidate-v1",fraction_bits=64,steps=101,
            predictor_scale=q(h**a/mp.gamma(1+a)),corrector_scale=q(h**a/mp.gamma(2+a)),
            predictor=[q(p[i+1]-p[i]) for i in range(101)],
            corrector_first=[q(v[i]-(i-a)*p[i+1]) for i in range(101)],
            corrector_lag=[q(v[i+2]+v[i]-2*v[i+1]) for i in range(100)])
if __name__=="__main__":
    a,b=coeff(100),coeff(160)
    assert a==b==json.loads(pathlib.Path(__file__).with_name("coefficients.json").read_text())
    print("Coefficient table reproduced at 100 and 160 decimal digits.")

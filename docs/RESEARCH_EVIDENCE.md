# Research evidence map

The following are historical, report-audited results of the Q64-v3 research campaigns, not measurements from this integrated repository or hosted CI. Counts refer to their specified experiment units; campaigns overlap and must not be summed as independent security evidence. The private reports and dataset bindings are not supplied in this candidate.

| Manuscript area | Historical evidence | Reproduction entry point |
|---|---|---|
| 3.2 numerical profile | 265 public numerical controls; six synthetic interoperability packages and 42 seed traces matched across tested Windows/Linux runs | `receiver/verify_q64_core.py`, `extended/run_extended_interop.py`, `specification/verify_spec_vector.py` |
| 5.1 primary statistics | 100 normalized MR, 300 exact correct-key recoveries across original, plaintext-flip and key-flip cases | `experiments/final-statistics/run_final_results.py` |
| 5.2 native authentication | 200 valid native recoveries and 2,400 negative requests rejected per Python/Go receiver; includes authorized outer-tag recomputation for inner-check isolation | `receiver/run_q64_medical_security.py` |
| 5.2 synthetic mutation | 1,693 requests per Windows/Linux platform, 1,574 distinct inputs; 80 replay-state controls per platform reuse mutation inputs | `receiver/run_q64_security_inventory.py` |
| 5.2.1 security games | 480 training and 1,800 held-out challenges across three synthetic groups; no significant advantage detected for the fixed classifiers | `experiments/security-games/run_security_games.py` |
| 5.2.2 operational replay | 54 operational checks per tested Windows/Linux platform, including expected limitations under stale and independent state | `experiments/replay-operational/run_replay_operational.py` |
| 5.3 factorial | 100 normalized MR × 32 cells; 6,400 correct-key recoveries and 3,200 ciphertext-mutation controls | `experiments/factorial/run_factorial_ablation.py` |
| 5.4.1 performance | 1,200 measured roundtrips across normalized and native configurations | `performance/run_q64_performance.py` |
| 5.4.1 matched AEAD | 1,200 native roundtrips total (600 per method); 1,800 negative controls per method | `experiments/matched-aead/run_matched_aead.py` |
| 5.4.2 baseline comparison | 1,200 main measured pairs plus 35 Afzal interpretation trials; exact reconstruction of unmodified inputs | `baselines/run_baseline_comparison.py` |
| 5.6 native boundary | 100 MR and 100 CT byte-exact native recovery; clear container bytes are exposed | `experiments/dicom-boundary/run_boundary_audit.py`, native receiver |

## Selected historical quantitative results

Primary normalized MR statistics (mean across 100 images): entropy 7.999136 bits; NPCR 99.609694%; UACI 33.466608%; key NPCR 99.609296%; ciphertext bit Hamming distance for the one-bit key change 49.999398%. The perturbation flips the center pixel's LSB, not the original CFP9 corner-pixel protocol. Statistics include padding. These values are empirical diagnostics, not security proofs.

Normalized MR serial-to-eight-worker speedups: 1.749× encryption, 1.687× authenticated decryption. Matched native roundtrip mean latencies (seconds): AMIE MR 1.748401, AES-GCM MR 0.066178; AMIE CT 1.720902, AES-GCM CT 0.063166. These are distinct timing scopes. The matched workflow includes independent Go reception and the same replay policy, but not network or external delivery acknowledgment. AES-GCM was faster and had smaller storage overhead.

The factorial analysis separates Chen, Baker permutation, block feedback, global recurrence and plaintext context. Global recurrence and protected context have overlapping differential effects; the Chen-disabled control uses HMAC-SHA512-derived seeds. No independent cryptographic advantage of Chen or Baker is established. The baseline reconstructions do not provide equivalent authenticated services and are not author-identical implementations.

## Evidence provenance and gaps

- `extended/Linux_R14_Report.json` is a historical synthetic report, not a result from this release. It records `synthetic_layout_shim: true`, so it does not verify real DICOM parsing on Linux. Separate hosted rc.1 results established synthetic interoperability on macOS 15 Intel as well as Windows and Ubuntu 24.04 using real pydicom.
- The normative coefficient table and protocol vectors are included; their exact public byte encodings are independent of private medical selection records.
- Full factorial medical reruns require a private digest file; externalizing the digest changed the runner hash, not the frozen cryptographic source. Historical report verification requires the original private harness.
- The full R2-6 novelty assessment, final figure-generation audit and historical private evidence are not included. The figures used in the manuscript require separate rights/privacy review. Do not claim this archive alone reproduces all figures or all tables.
- Bootstrap intervals in the matched and factorial experiments are image-level exploratory summaries without patient clustering; factorial intervals are not multiplicity-adjusted. Synthetic classifier results address only the tested challenge distribution.
- The v2.0.1 documentation-only release at commit `84a24df090ced0612d846e3b03ade1151c6756be` passed all three hosted platform jobs (Ubuntu 24.04, Windows and macOS 15 Intel; [workflow #6](https://github.com/mohammedkareem-hub/AMIE-BakerChen/actions/runs/51419528557)). The retained offline artifact comparison confirmed 11 synthetic test groups, 265 Q64 numerical cases, six synthetic DICOM packages and 42 deterministic seed traces per platform. These counts refer to that specific validated commit; consult the release page and Actions for validation of any subsequent snapshot. Transitive dependency locking and full medical reproduction from authorized private records remain outside this validation.

See the protocol specification, experiment README and publication gate for exact test commands and limits.

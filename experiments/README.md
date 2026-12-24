# Experiment harnesses

Run each experiment from its own directory. The six snapshots retain the frozen source and study harnesses, except for the documented packaging-only externalization of the factorial dataset digest. The original factorial harness remains in private evidence. Output paths must be fresh and outside the repository (or in ignored `runs/` directories). Use public test material only for smoke checks. Real medical runs require an authorized local dataset and controlled storage; temporary files are not securely erased.

| Directory | Synthetic command (Python) | Full study |
|---|---|---|
| matched-aead | `run_matched_aead.py --smoke --workers 2 --repeats 1 --report <new.json>` | 100 MR + 100 CT, matched AEAD |
| factorial | `run_factorial_ablation.py --smoke --workers 2 --report <new.json>` | 100 MR × 32 cells |
| security-games | `run_security_games.py --smoke --workers 2 --report <new.json>` | Synthetic classifier games, no clinical input |
| dicom-boundary | `run_boundary_audit.py --smoke --report <new.json>` | Authorized 100 MR + 100 CT |
| replay-operational | `run_replay_operational.py --smoke --report <new.json>` | Synthetic operational controls |
| final-statistics | `run_final_results.py --smoke --workers 1 --out <new-directory>` | Normalized MR metrics and figures |

Prefix each command with `python`. Consult `--help` for arguments; run the matching verifier when provided. Matched AEAD additionally needs cryptography and Go. Replay operational needs Go and SQLite. Install the requirements in a separate test environment; see `../docs/REPRODUCIBILITY.md` for details. Use only synthetic inputs for these smoke checks. Synthetic timings are not medical benchmark results.

The original final-statistics harness loads `normalized_reference_hashes.json` even in smoke mode. For a synthetic-only run, create an untracked file of that name containing `{}` in `experiments/final-statistics/`; the full medical run needs the original privately held hash mapping and the verifier additionally requires the private `Representative_Local_Report.json`. Neither is distributed here. Do not commit either file. The clinical dataset, historical per-image reports and representative medical images are excluded. The R2-6 evidence audit and the final figure-generation materials are held separately for privacy and rights review; do not infer that their inclusion or release has been approved.

These instructions do not claim that the hosted synthetic workflows, including v2.0.1, ran every expanded experiment. The hosted synthetic runner covers its defined smoke checks; full medical runs and the optional full-security campaign are separate.

### Private dataset binding

The public-facing factorial harness reads the original frozen dataset digest from `data/selected/frozen_manifest_sha256.txt` under its `--dataset-dir` root. The digest is intentionally withheld, and is not required for synthetic smoke tests. Retain the original private harness to verify the historical factorial report: the packaging-only change modifies the harness SHA-256, so the original report must not be presented as a rerun of this edited harness. The factorial engine and frozen cryptographic sources remain unchanged.

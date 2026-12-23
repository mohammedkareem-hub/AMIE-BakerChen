# AMIE-BakerChen

An Authenticated Medical Image Encryption Framework with Parallel Baker Block Diffusion and Fractional-Order 4D Chen Dynamics

AMIE-BakerChen is a research implementation combining HKDF-SHA256 key separation, deterministic Q64 fractional-order four-dimensional Chen state generation, SHAKE-256-driven Fisher–Yates permutation, parallel Baker block processing with cumulative feedback, plaintext-sensitive bidirectional diffusion, and HMAC-SHA256 authentication. The native-DICOM profile supports reversible Pixel Data protection and a separate authenticated envelope. An independent Go receiver and a persistent SQLite replay wrapper are included.

**Research software, not for clinical use.** The `v2.0.0` research release was published on GitHub. This documentation-only update is prepared for `v2.0.1`; it is not a new cryptographic protocol. Publication of `v2.0.0` does not establish institutional or third-party redistribution clearance; see the publication gate. The tested protocol identifier is `AMIE-BakerChen-Q64-v3`; the native profile is `AMIE-Native-DICOM-Q64-v1`. The earlier CFP9 wire format is incompatible. Historical filenames and literal seed-domain identifiers remain unchanged to preserve interoperability.

## Start here

- [Protocol specification](specification/AMIE_Q64_v3_Protocol_Specification.md): exact arithmetic, coefficient table, key separation, serialization, authentication and validation.
- [Reproduction guide](docs/REPRODUCIBILITY.md): environment, clean inventory verification, synthetic checks and experiment boundaries.
- [Evidence map](docs/RESEARCH_EVIDENCE.md): historical results and the corresponding experiment paths, including limitations and manuscript section mapping.
- [Experiment harnesses](experiments/README.md): synthetic and authorized medical workflows.
- [Security scope](docs/SECURITY_SCOPE.md): confidentiality boundary, nonce policy, replay semantics and limits.
- [Publication gate](PUBLICATION_GATE.md): release history, outstanding rights and verification checks.

## Repository layout

| Path | Purpose |
|---|---|
| `receiver/` | Frozen Python core, native envelope, independent Go receiver, replay wrapper and public synthetic fixtures |
| `specification/` | Normative protocol description, coefficient table and independent verification |
| `extended/`, `synthetic_numerics/` | Multi-vector interoperability and numerical validation |
| `performance/`, `baselines/` | Performance and controlled baseline comparison harnesses |
| `experiments/` | Matched AEAD, factorial ablation, synthetic security, confidentiality boundary, operational replay and final statistics |
| `table_tools/` | Historical evidence verification utilities (private reports required) |
| `.github/workflows/` | Hosted synthetic workflow; rc.1 and v2.0.0 passed across three platforms |

Repeated source snapshots are intentional to preserve tested layouts and source hashes. They are not independent algorithm versions. No medical source files, medical-image figures, medical ciphertext, private selection manifests or historical per-image medical reports are included.

## Synthetic validation

Use a separate working copy and a virtual environment outside the repository. With Python and Go available:

```sh
python verify_upload_inventory.py
python -m pip install -r requirements-synthetic.txt
python verify_release.py
python run_synthetic_checks.py --out runs/local
```

Use a fresh output directory. `--full-security` adds the synthetic mutation/replay campaign. The expanded experiment harnesses require additional checks. Do not enable the layout shim for real-parser validation. Direct dependency pins were used successfully in the rc.1 hosted run; transitive resolution is not a lock file. The documentation/license update in v2.0.0 passed all three hosted jobs (workflow #4). Detailed artifact comparison for that run remains pending; this documentation-only update requires a fresh run. Read the reproduction guide before staging or publishing.

## Scientific limitations

Only native Pixel Data is encrypted; the preserved DICOM container and public technical context are authenticated but not confidential. Fixed keys/nonces and deliberate nonce reuse in experiments are research fixtures only. The study does not prove IND-CPA or IND-CCA security, an independent advantage from Chen or Baker processing, or clinical readiness. The matched AES-256-GCM reference achieved lower latency and storage overhead in the historical native-object benchmark.

## Availability and citation

The underlying MR and CT collections are hosted by TCIA; use authorized local access and comply with dataset terms. The exact private selection records and original report artifacts are required for full medical reproduction and are not included. The artifact currently supports inspection and synthetic validation, not turnkey independent reproduction of the medical dataset results. See [CITATION.cff](CITATION.cff) for software citation metadata and [LICENSE](LICENSE) and [third-party notices](THIRD_PARTY_NOTICES.md) for the scope of the authors' MIT license. The published software release is [v2.0.0](https://github.com/mohammedkareem-hub/AMIE-BakerChen/releases/tag/v2.0.0). No article DOI or accepted publication is claimed.

The rc.1 snapshot at commit `618057431e749f8ec2880061f7517feaf792e844` passed all 11 synthetic check groups on Ubuntu 24.04, Windows and macOS 15 Intel (run `51381227191`). The offline artifact audit matched 265 numerical cases, six DICOM packages and 42 seed traces per platform. The detailed artifact counts apply to that rc.1 commit. The subsequent v2.0.0 commit `51c81dcd8c84c3cba82041d63a8dac5bb35e607e` passed all three hosted jobs (workflow #4); its three artifacts have not yet been independently compared. The full-security option and full medical experiments were outside those hosted runs. This documentation update is not yet CI-validated.

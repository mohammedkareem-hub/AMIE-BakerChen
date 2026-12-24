# License scope and third-party notices

The MIT text in `LICENSE` applies only to original software and associated
documentation for which the named copyright holders have authority to grant
the license. It does not relicense third-party material or confer rights to
medical datasets, published articles, figures, standards, external packages or
services. Third-party material retains its applicable terms. The project authors confirm original development of the distributed code and report no institutional or funding restrictions on its release. This is an author declaration, not an independent legal opinion.

## Research attribution

The following are methodological references, not a grant of rights to the
authors' original software or publications:

- Kamal et al. (2021), IEEE Access, DOI 10.1109/ACCESS.2021.3063237.
  Controlled reconstruction: `baselines/source/kamal2021_repro.py`.
- Afzal et al. (2025), Discover Computing, DOI 10.1007/s10791-025-09876-9.
  Controlled reconstruction: `baselines/source/afzal_p21.py`.
- Liu et al. (2026), Cybersecurity, DOI 10.1186/s42400-025-00541-8.
  Controlled adaptation: `baselines/source/liu2026_repro.py`.
- Alexan et al. (2023), IEEE Access, DOI 10.1109/ACCESS.2023.3282160.
  Fractional-order Chen model used in the research implementation.
- HKDF: RFC 5869; SHA-256: FIPS 180-4; SHAKE256: FIPS 202;
  HMAC: FIPS 198-1 (as cited in the manuscript).

The baseline implementations are described in the research records as
independent controlled reconstructions, not author-identical source code.
The authors confirm that these reconstructions and the handwritten Go SHAKE256 implementation were developed within the project, rather than copied from unlicensed external code. No third-party code ownership
or author endorsement is inferred from a citation.

## External runtime dependencies

The Python packages NumPy, pydicom, mpmath, Pillow, matplotlib and
cryptography are installed separately from `requirements-synthetic.txt`;
their distributions are not vendored here. Python, Go, their standard
libraries, and the GitHub Actions referenced in the workflow are external
components. Their respective licenses and terms remain applicable, including
those of transitive dependencies. The Go module files have no external
module requirements. This is not a complete dependency license inventory.

## Data and publication boundaries

The TCIA MR and CT collections are subject to their own access and usage
conditions. Medical files, medical ciphertext, medical hash manifests,
and private per-image evidence are not distributed. Included DICOM fixtures
are synthetic validation material, not patient scans. Figure rights and
privacy require a separate review. Citation metadata does not claim an
accepted article or article DOI.

## Review status

A static scan of the candidate found no explicit third-party copyright or
SPDX notices in the inspected text/code files. Absence of a notice is not
proof of original authorship or permission. The authors confirm the licensing and provenance of their original work. Dataset rights and third-party dependency terms remain separate. For future changes, if external code is incorporated, retain required notices and comply with its terms, or remove/replace it and revalidate.

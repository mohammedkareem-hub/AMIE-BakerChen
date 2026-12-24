# Publication history and verification scope

## Completed release evidence

- The initial private candidate contained 449 exact files. The Ubuntu runner was corrected with a matching checksum update.
- Hosted rc.1 run 51381227191, commit 618057431e749f8ec2880061f7517feaf792e844: all 11 synthetic groups passed per platform. The offline comparison matched 265 numerical cases, six synthetic DICOM packages and 42 seed traces per platform.
- v2.0.0 commit 51c81dcd8c84c3cba82041d63a8dac5bb35e607e passed all three hosted jobs (workflow #4). The release was published and its 452-file inventory and tag were checked. A detailed comparison of workflow #4 artifacts is not part of the retained offline audit.
- The v2.0.1 documentation-only release at commit `84a24df090ced0612d846e3b03ade1151c6756be` passed all three hosted platform jobs (Ubuntu 24.04, Windows and macOS 15 Intel; [workflow #6](https://github.com/mohammedkareem-hub/AMIE-BakerChen/actions/runs/51419528557)). The retained offline artifact comparison confirmed 11 synthetic test groups, 265 Q64 numerical cases, six synthetic DICOM packages and 42 deterministic seed traces per platform. These counts refer to that specific validated commit; consult the release page and Actions for validation of any subsequent snapshot.
- The repository owner published v2.0.1 and designated it the latest release at that time. Its 452-file inventory was verified locally. Compared with v2.0.0, only seven documentation files and the checksum manifest changed.
- The project authors confirm that the distributed original code was developed within the project, that MIT licensing is authorized and that no institutional or funding restrictions prevent redistribution. This is an author declaration, not independent legal verification. Third-party dependencies and datasets retain their applicable terms.

## Continuing verification and distribution procedure

- Review applicable rights and privacy for any future change; retain required attribution.
- Keep medical source files, medical ciphertext, private selection manifests, per-image reports and other restricted evidence out of public Git history.
- Verify the exact file inventory and staged bytes, retain validation reports, and record the commit and run identifiers before publishing a new release.
- Preserve existing tags. Cite an exact release or commit. Consult its release notes and GitHub Actions run for validation of that snapshot; the historical evidence above does not predict the outcome of future CI jobs.
- Document reproducibility limitations, including private dataset access, incomplete transitive dependency locking, optional full-security tests, expanded harness scope and non-fatal CI warnings.

Static review and synthetic testing do not establish formal cryptographic security or clinical readiness. Hosted synthetic jobs are not full medical or full-security reruns.

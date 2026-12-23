# Publication gate - OPEN

## Release history and completed evidence

- FINAL-4.3 scoped static privacy/integrity audit and FINAL-4.4 documentation.
- Initial private upload of 449 exact files; Ubuntu runner correction and
  matching checksum update.
- Hosted rc.1 run 51381227191, commit
  618057431e749f8ec2880061f7517feaf792e844: 11/11 synthetic groups per platform
  on Ubuntu 24.04, Windows and macOS 15 Intel; real pydicom, no layout shim.
  FINAL-4.7 offline artifact audit matched 265 numerical cases, six synthetic
  DICOM packages and 42 seed traces per platform.
- Original-work MIT licensing and author consent were reported by the user.
  Institutional and third-party rights are not independently verified.
- v2.0.0 commit 51c81dcd8c84c3cba82041d63a8dac5bb35e607e passed all three
  hosted jobs (workflow #4). The user verified 452 exact files and the
  local/remote tag commit. Detailed comparison of the three new artifacts
  is still pending.
- The v2.0.0 GitHub Release was published and the repository was made public
  by its owner. This does not certify completion of the publication gate.
- This documentation-only update is prepared for v2.0.1. It does not
  change the protocol, experimental values, executable sources, fixtures
  or workflow. Its hosted validation and release are not yet complete.

## Open checks

- [ ] Confirm institutional/funder ownership and third-party provenance,
      especially baseline reconstructions and handwritten Go SHAKE256;
      review applicable terms and retain required notices. See
      THIRD_PARTY_NOTICES.md. Restrict public access pending confirmation.
- [ ] Retain and compare all three v2.0.0 CI artifacts against rc.1.
- [ ] Verify this documentation update locally; rerun hosted CI on its
      new commit, retain reports and review the results before tagging.
      Do not move existing tags.
- [ ] Review dataset terms, figure permissions and privacy. No medical
      records, medical ciphertext, medical hashes or private evidence may
      be committed.
- [ ] Resolve or document remaining reproduction gaps: private medical
      selection records, optional full-security campaign, expanded harness
      scope, transitive dependency locking and non-fatal CI warnings.
- [ ] After clearance and successful validation, publish the documentation
      patch, verify access and update the manuscript citation if applicable.

Static review and synthetic testing are not formal security proof or clinical
validation. The hosted runs do not constitute full medical or full-security
reruns. Existing public distribution does not establish permission.

# Publication gate - OPEN / PRIVATE

## Completed evidence

- FINAL-4.3 scoped static privacy/integrity audit and FINAL-4.4 documentation.
- Private upload of 449 exact files, followed by the Ubuntu runner correction
  and matching checksum update.
- Hosted rc.1 run 51381227191, commit
  618057431e749f8ec2880061f7517feaf792e844: 11/11 synthetic groups on each
  of Ubuntu 24.04, Windows and macOS 15 Intel; real pydicom, no layout shim.
  FINAL-4.7 offline artifact audit matched 265 numerical cases, six synthetic
  DICOM packages and 42 seed traces per platform. No full medical rerun or
  full-security campaign was included in that hosted run.
- Annotated tag v2.0.0-rc.1 was pushed. The GitHub Release is a draft.
- The user confirmed author consent for public distribution of their own
  code and MIT licensing of their original work. License scope and citation
  metadata are recorded in this documentation update. Institutional and
  third-party rights are not independently verified.

## Still required before public distribution

- [ ] Confirm institutional/funder ownership and third-party provenance,
      especially baseline reconstructions and handwritten Go SHAKE256;
      review applicable terms and retain required notices. See
      THIRD_PARTY_NOTICES.md. Confirm copyright and citation names.
- [ ] Verify exact clean and staged inventory of this documentation update;
      rerun hosted CI on the new commit, retain the reports and compare
      against rc.1. Do not move the rc.1 tag.
- [ ] Review dataset access terms, figure permissions and privacy, final
      manuscript and artifacts. No medical records, medical ciphertext,
      medical hashes or private evidence may be committed.
- [ ] Resolve or document remaining reproduction gaps (private medical
      selection records, optional full-security campaign, expanded harness
      scope, transitive dependency locking, and non-fatal CI warnings).
- [ ] Only after approval, create a versioned release, verify access and URL,
      and update the manuscript using the actual release information.

Static review and synthetic testing are not formal security proof or
clinical validation. Keep the repository private until these gates close.

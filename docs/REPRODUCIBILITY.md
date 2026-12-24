# Reproduction and verification guide

## Scope

The Q64-v3 source snapshot is frozen. The configured CI environment uses Python 3.13.5 and Go 1.23.2; `requirements-synthetic.txt` lists direct dependency pins. The historical Windows medical measurements were performed under a different documented environment (Python 3.14.6, Go 1.27.5 where used). Do not substitute synthetic timing results for the medical timings. Record actual versions and platform in every new report. The direct dependencies installed successfully in the rc.1 hosted run; transitive dependency resolution is not a complete lock file.

## Windows PowerShell: clean inventory

Extract the ZIP into a fresh directory. From its root, before generating outputs:

```powershell
python --version
go version
git --version
python verify_upload_inventory.py
```

Expected inventory: the exact archived set including `SHA256SUMS.txt`. The inventory utility checks every listed file and rejects extra files (even ignored ones); it excludes `.git` internals. Verify the archive SHA-256 against the separately delivered audit before extracting. Do not manually edit source or manifest files.

## Separate local test copy

Make a second extraction for experiments. Use a virtual environment outside both extracted directories. Example for PowerShell, assuming Python 3.13 is installed:

```powershell
py -3.13 -m venv "$env:USERPROFILE\amie-q64-test-venv"
$Py = "$env:USERPROFILE\amie-q64-test-venv\Scripts\python.exe"
& $Py -m pip install -r requirements-synthetic.txt
& $Py -m pip check
& $Py verify_release.py
& $Py run_synthetic_checks.py --out runs/local
```

The runner needs `go` on PATH. If dependency installation or any check fails, retain the exact error and report. Do not change protocol code or quietly replace dependencies; record any environment correction and revalidate it. Successful synthetic checks include real pydicom parsing only when the dependency is available and the layout shim is disabled. The optional `--allow-layout-shim` mode is a restricted layout diagnostic, not a real parser test. For a fresh output path use `runs/local-full` with `--full-security`. Review `R17_Report.json`, its `pass_` field, all per-test logs, and `real_pydicom` before interpreting success.

The v2.0.1 documentation-only release at commit `84a24df090ced0612d846e3b03ade1151c6756be` passed all three hosted platform jobs (Ubuntu 24.04, Windows and macOS 15 Intel; [workflow #6](https://github.com/mohammedkareem-hub/AMIE-BakerChen/actions/runs/51419528557)). The retained offline artifact comparison confirmed 11 synthetic test groups, 265 Q64 numerical cases, six synthetic DICOM packages and 42 deterministic seed traces per platform. These counts refer to that specific validated commit; consult the release page and Actions for validation of any subsequent snapshot. Hosted jobs are separate from local medical trials. The existing runner does not execute every expanded experiment in `experiments/`.

## Additional synthetic experiment checks

Use a fresh report/output path per invocation, outside the clean staging tree. Change into the directory listed in `experiments/README.md` before executing its command. Use the actual environment Python executable, not an unrelated Python interpreter. The final-statistics smoke run needs the untracked placeholder `normalized_reference_hashes.json` containing `{}` in its own directory; this is never a valid medical reference mapping. Never stage it. The factorial full run needs the privately retained original dataset digest, not a newly fabricated substitute. Full medical runs require authorized datasets, exact private selection records, original preprocessing and frozen reference bindings; they are outside the public synthetic workflow.

Reports and logs from a full medical run must remain in controlled private storage, including image hashes, ciphertext, filenames, identifiers, temporary outputs and figures. Do not upload those artifacts to CI. A temporary directory is not secure erasure.

## Staging and release

For future updates, review applicable rights and privacy checks in `PUBLICATION_GATE.md` before distribution. Use a verified clean staging tree and only reviewed changes. Before push, run the exact inventory and staged-blob checks; `.gitattributes` prevents text normalization of the frozen bytes. Do not force-add ignored files. No production key or clinical records may enter Git history. Record the final commit, workflow run IDs, actual environments, test scope and failures; publish a new tag only after reviewing the applicable checks and validation results; preserve prior tags. Changing any file after checksum creation requires a reviewed new manifest and revalidation.

## Reproduction boundaries

The MR collection is Vestibular-Schwannoma-MC-RC and the CT collection is LIDC-IDRI (TCIA, manuscript references [32,35]). The original primary evaluation used 100 selected normalized MR images, a separate native profile used 100 MR and 100 CT objects. The exact private dataset snapshot, selection manifests and per-image evidence are not distributed. The public synthetic fixtures do not recreate those clinical results. Historical reports must be audited against their original harness versions, notably the factorial runner before externalization of the dataset digest.

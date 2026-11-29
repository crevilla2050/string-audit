# Apply release boundary — 0.9.4.1

`dennis apply PLAN` previews without changing project files. The confirmation token is the exact 12-character short payload hash shown in preview. Confirmed plans that require file mutations are rejected; nested targets, helper-file deletion, and artifact clean/isolate modes are also unavailable. Transactional transformation execution is planned for 0.9.5, not provided by this release. DEX identity, signatures, portable evidence, lineage, and recovery do not depend on apply execution.

The following existing tests retain their historical mutation expectations as 0.9.5 regression specifications:

- `src/dennis/tests/test_apply_containment.py::test_swap_before_write_rejected`
- `src/dennis/tests/test_apply_containment.py::test_helper_insert_and_remove`
- `src/dennis/tests/test_apply_staging_safety.py::test_apply_preview_confirmation_and_repeated_success`

Run the supported 0.9.4.1 release gate with:

```sh
python -m pytest src/dennis/tests \
  --deselect=src/dennis/tests/test_apply_containment.py::test_swap_before_write_rejected \
  --deselect=src/dennis/tests/test_apply_containment.py::test_helper_insert_and_remove \
  --deselect=src/dennis/tests/test_apply_staging_safety.py::test_apply_preview_confirmation_and_repeated_success
```

The complete suite intentionally retains these three failing tests; deselection is specific to this release gate and does not establish transactional execution or rollback.

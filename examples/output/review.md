# Security review for `fleet-maintenance-demo`

**HOLD** under policy v1. A person must decide on release.

Imported 4 records. Retained 3 distinct findings. Unmatched assessments: 0.

| Priority | Likelihood × impact | Evidence | Review |
| --- | --- | --- | --- |
| HIGH | 2 × 3 = 6 | `bandit:B501:fleet/client.py:41` | Pending |
| MEDIUM | 2 × 2 = 4 | `pip-audit:DEMO-001:fleet-demo-reader@1.2.0` | Pending |
| LOW | 1 × 1 = 1 | `bandit:B101:fleet/export.py:18` | Pending |

## 1. Certificate validation

**HIGH** &nbsp; `bandit:B501:fleet/client.py:41`

Scanner severity: HIGH.

`The client crosses a partner network. An untrusted response could change the maintenance schedule.`

**Action.** Use certificate verification and configure the intended trust store.

**Retest.** Check that the client accepts the test CA and rejects an untrusted certificate.

- [ ] Record the owner, decision and retest evidence in the change record.

## 2. Dependency advisory

**MEDIUM** &nbsp; `pip-audit:DEMO-001:fleet-demo-reader@1.2.0`

Scanner severity: UNKNOWN.
Reported fix versions: `1.2.1`.

`A partner can supply the optional format. A failed import would delay one batch until manual recovery.`

**Action.** Check applicability and upstream guidance before changing the pinned version.

**Retest.** Run compatibility tests and repeat the dependency audit on the rebuilt environment.

- [ ] Record the owner, decision and retest evidence in the change record.

## 3. Runtime validation

**LOW** &nbsp; `bandit:B101:fleet/export.py:18`

Scanner severity: LOW.

`This assertion checks a display label in an isolated export. The source record remains unchanged.`

**Action.** Use explicit validation for production checks that must always run.

**Retest.** Run the same negative test with and without Python optimisation.

- [ ] Record the owner, decision and retest evidence in the change record.

## Traceability

AI mode: off. Input fingerprints use SHA-256.

- bandit `6502834238de1f9ba5f97b4add5bf4475d55982b7ea85c6fcdbdc865a50b3ca2`
- audit `fb02ea29656ce28a16bbb08b6e1806140acd3f46409a970439376ad5c64e49ba`
- context `61e13f75713c07fd3330caddcb680d7fa29f5ec81f573acf86635817c7ba5d96`

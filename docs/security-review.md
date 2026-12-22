# Architecture review and threat model

**Scope.** A security analyst runs the CLI on one asset at a time. A release owner uses the resulting worklist to decide what to fix or investigate. The example is a fictional fleet maintenance service. The assessment below concerns the **triage tool itself**.

## Data flow and trust boundaries

```mermaid
flowchart TD
    A["Bandit and pip-audit exports"] -->|Untrusted JSON| C["Validate and deduplicate"]
    B["Analyst risk estimates"] -->|Local JSON| C
    C --> D["Score and apply policy"]
    D -->|Baseline evidence| E["Write review packet"]
    D -->|Selected fields only| F["Local Ollama API"]
    F -->|Untrusted reply| G["Validate draft"]
    G -->|Optional suggestion| E
    E --> H["Human release review"]
```

**Assets.** Preserve the integrity of the release decision, the confidentiality of code and analyst notes, and the connection between each recommendation and its source.

**Assumptions.** The workstation, parent output directory and installed Python package are trusted. A reviewer obtains both reports from an authorised build and confirms they cover the same revision. The CLI cannot authenticate the scanner, the local model server or the analyst. It never deploys changes.

### Design decisions

| Choice | Reason | Cost |
| --- | --- | --- |
| Import existing reports | Keep scanner privileges, source trees and dependency installation outside the tool | Coverage depends on the upstream job |
| Match the exact rule and location | A finding moved to a different line cannot silently inherit a previous score | Refactors require reconciliation |
| Score before contacting a model | The release hold must be reproducible with the model offline | The reviewer supplies the business context |
| Give the model fixed control text and numeric factors | Free-form scanner text may contain instructions or proprietary material | Advice is less specific and may repeat the playbook |
| Keep human decisions in the change record | The process has no authenticated approver or durable audit log | The reviewer must link the evidence back to the ticket |

## STRIDE review

The risk column estimates exposure **before** the listed control in this local demo. The final column describes remaining work. These are engineering judgements, not empirical frequencies.

| Threat | Risk | Implemented control | Test and residual risk |
| --- | --- | --- | --- |
| S · Spoofing | High. A different process impersonates the model | Fixed loopback endpoint, model name check and no redirects | `test_redirect_is_refused`. A local process can still claim the same model name. Disable AI on untrusted hosts. |
| T · Tampering | High. Conflicting records conceal a finding | Reject ambiguous JSON keys, inconsistent duplicates and stale mappings at the gate | `test_conflicting_duplicates_are_rejected`. A well-formed forged export remains possible. Verify upstream provenance. |
| R · Repudiation | Medium. A team cannot reconstruct a decision | Fingerprint the inputs, record the policy version and refuse an existing destination | `test_fresh_output_required`. Fingerprints cannot identify an approver. Keep the decision in an access-controlled ticket. |
| I · Information disclosure | High. Source snippets or internal notes reach the model | Allowlist prompt fields and discard scanner prose | `test_only_allowlisted_context_crosses_boundary`. Local reports still reveal names, versions and rationale. Restrict access and retention. |
| D · Denial of service | Medium. Large inputs or a stalled service delay review | Limit input size and row counts, cap replies and requests, use a socket timeout and stop after failure | `test_oversized_completion_is_refused` and `test_ai_failure_preserves_risk_decision`. The timeout covers individual socket operations. Bound total runtime in CI. |
| E · Elevation of privilege | High. Generated text attempts to change a decision or trigger an action | No tool execution, fixed draft fields, separate score and pending review | `test_http_contract_and_priority_invariant`. Convincing but wrong advice can still mislead a human. Validate against the original evidence. |

## Worked release decision

**Scenario.** A maintenance client consumes updates over a partner network. The fictional report raises B501. The reviewer assigns likelihood 2 because the path crosses a trust boundary and impact 3 because a false schedule can affect maintenance decisions. The resulting score of 6 triggers a hold.

**Proposed treatment.** The client owner should configure the correct trust store and retain certificate verification. In a test environment, check that the intended certificate succeeds and an untrusted certificate fails. Rebuild, regenerate both reports and reconcile removed keys. Keep the original and new evidence with the decision. No remediation or acceptance has been performed by this example.

**Counterexample.** The same scanner severity in an isolated test client handling disposable data could justify 1 × 1. The test `test_same_scanner_severity_with_different_context` exercises that branch. Reducing the score requires evidence that the deployment really is isolated.

## Standards context

This is a narrow educational mapping to the [NIST Cybersecurity Framework 2.0, pp. 18–19](https://doi.org/10.6028/NIST.CSWP.29). It does not establish compliance.

| Outcome | Evidence here | Outside this prototype |
| --- | --- | --- |
| ID.RA-01 | Link each imported observation to its rule and location | Confirm the issue in the source system |
| ID.RA-04 | Record likelihood, impact and reasoning | Validate the assumptions with a service owner |
| ID.RA-05 | Apply the same matrix to each reviewed observation | Calibrate the thresholds to business risk appetite |
| ID.RA-06 | Suggest a treatment and a retest | Assign a named owner, track deadlines and approve residual risk |

## Before using real customer data

Confirm export provenance, minimise the input, set a retention period and use a private workspace. Check the local model service and its logging configuration before enabling inference. An organisation may require offline-only operation. Leave the extension disabled when approval is absent.

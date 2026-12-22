# AI-assisted security triage

**Which finding should hold a software release, and why?** This Python CLI combines existing Bandit and pip-audit reports with a reviewer’s assessment of business risk. It produces a prioritised worklist with the evidence, proposed action and retest for every item.

[Example report](examples/output/review.md) · [STRIDE threat model](docs/security-review.md) · [Risk policy](docs/policy.md) · [AI evaluation](docs/ai-review.md) · [GitHub Actions](https://github.com/GonzzaloBarbosa/ai-security-triage/actions)

## A worked example

A fictional fleet maintenance service receives schedule changes from a partner. The reviewer has to decide whether to release a new version. Four synthetic observations describe three distinct issues.

| Evidence | Reviewer’s reasoning | Score | Priority |
| --- | --- | ---: | --- |
| Client certificate validation | A partner response may change maintenance dates | 2 × 3 | High |
| Dependency advisory | An import failure delays one recoverable batch | 2 × 2 | Medium |
| Runtime assertion | Only a display label in an isolated export is affected | 1 × 1 | Low |

**Release on hold.** Review the trust configuration first. Verify both a trusted and an untrusted test certificate before reconsidering the release. All findings remain pending human review.

## What the model got wrong

The first successful live run returned three correctly formatted recommendations. All three repeated existing test instructions. The CLI now flags high word overlap with existing guidance while keeping the original remediation and risk score intact. [Review the experiment and its limitations](docs/ai-review.md).

## Reproduce the review

Use Python 3.11+ from the repository root. The default path uses only the standard library, makes no model requests and needs no credentials.

```sh
python -m triage --bandit examples/bandit.json --audit examples/pip-audit.json --context examples/context.json --out reports/demo
python -m unittest discover -v
```

Open `reports/demo/review.md` or read `reports/demo/review.json` in a pipeline. Use a fresh output directory for each run. The 28 automated tests include a byte-for-byte comparison with the published examples. [Try the follow-up exercise](docs/policy.md#reconciliation-exercise) to see why removing a finding alone cannot clear the hold.

## How the decision works

1. **Import.** Read two existing JSON exports. Bandit supplies static application security testing (SAST) evidence and pip-audit supplies software composition analysis (SCA) evidence. This tool performs no scans, installs no packages and opens no paths named by a report.
2. **Reconcile.** Collapse equivalent findings using source, rule and location. Stop on conflicting records, reported scan errors or skipped dependencies.
3. **Assess.** A reviewer supplies likelihood, impact and a short justification per finding in [context.json](examples/context.json). A scoring rule calculates the priority. Missing ratings remain unrated.
4. **Review.** The CLI adds recommended actions, retest steps and input fingerprints. With `--ai`, a local model can also suggest a remediation step and a verification question. Its output stays separate from the decision.

For a new authorised dataset, start with `{"asset":"demo","assessments":{}}`. The first run lists the keys to assess. Copy the keys into a private context file, record the rationale and rerun. Keep exports and reports private. Filenames, package versions and context can be sensitive.

## Optional local inference

Use a trusted local [Ollama](https://docs.ollama.com/) installation with cloud features disabled. Download the small model once. The second command uses only the sample inputs.

```sh
ollama pull qwen2.5:0.5b
python -m tests.live_model
```

Add `--ai` to a review command to request drafts. Only fixed playbook text, categorical risk information and a flag about fix availability go to the loopback API. If the service fails or its reply violates the schema, baseline guidance remains available. A valid reply can still be wrong.

## Pipeline behaviour

| Exit | Meaning |
| --- | --- |
| 0 | Report written. Without `--gate`, inspect the decision in the report. |
| 1 | With `--gate`, a high priority, unrated finding or unmatched assessment requires a hold. |
| 2 | Input or output failure. Discard any partial output. |

A zero exit code never grants approval. The optional live check runs on manual workflow dispatch or a main-branch push marked `[model-check]`. It uses only fictional data on a temporary runner.

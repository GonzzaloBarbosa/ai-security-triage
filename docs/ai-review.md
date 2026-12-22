# How the AI work was checked

This project uses AI in two places. Codex helped implement the CLI, write tests and draft documentation. The optional runtime feature calls a model served by Ollama to produce a short recommendation and a review question. Each part needs a different check.

## Development briefs

The initial implementation was AI-assisted. These are reproducible task briefs for reviewing or extending it. They describe acceptance criteria, not a verbatim chat transcript or a claim of independent human sign-off.

| Task | Context and constraints for a coding assistant | Check before accepting the change |
| --- | --- | --- |
| Import | Use the synthetic Bandit and pip-audit exports. Never read a file named inside a report. Deduplicate observations and reject contradictions. | Four observations give three findings. Change the severity of a duplicate and expect a validation error. |
| Policy | Accept explicit estimates from an analyst. A missing estimate cannot silently become low risk. Keep scanner severity visible. | Run all nine matrix cells, move a finding to a different line and compare the same rule across two asset contexts. |
| Model boundary | Use a fixed local endpoint. Send only the control, retest and selected factors. Keep a draft separate from the decision. | Inspect the actual request body, try a response with an extra score field and remove the model service. The baseline must survive. |
| Reporting | Include evidence, actions and retests. Keep the output useful with no model or network. | Regenerate both sample reports, compare bytes and refuse an existing destination. |
| Review | Compare a live model’s recommendations with the baseline guidance. Report repetitions and preserve the original control. | Run the synthetic smoke test. Inspect every accepted suggestion for applicability, correctness and added value. |

## A failure that changed the design

The [initial successful model check](https://github.com/GonzzaloBarbosa/ai-security-triage/actions/runs/51099664064) ran Qwen 2.5 0.5B on a temporary CPU runner. All three drafts fit the JSON contract and the release hold stayed unchanged. **All three also repeated a retest step.** For the certificate item, the model restated the positive and negative certificate checks. It did not explain how to configure the client.

A [shorter prompt experiment](https://github.com/GonzzaloBarbosa/ai-security-triage/actions/runs/51100358148) removed the retest text. The first call produced no usable draft and the remaining calls were skipped. The log does not establish a root cause. The integration kept the original prompt and added an independent overlap check.

The check compares lowercased word sets for the proposed recommendation and each existing action or retest. It flags a Jaccard similarity of at least 0.80. The warning is visible in both report formats. This is a simple way to catch near copies. It misses paraphrases, ignores word order and can flag a useful repetition. The threshold is illustrative.

### Results after adding the warning

The [verification run](https://github.com/GonzzaloBarbosa/ai-security-triage/actions/runs/51100825838) used the same three cases. The original matrix, evidence and release hold were identical with and without inference.

| Case | Schema valid | Overlap warning | Reviewer action |
| --- | --- | --- | --- |
| Certificate validation | Yes | Yes | Keep the trust store change and retain the generated question only as a review prompt. |
| Dependency advisory | Yes | Yes | Verify applicability with the package owner before selecting a version. |
| Runtime validation | Yes | Yes | Check the scope of the assertion before changing code. |

This tiny regression set cannot estimate detection accuracy or demonstrate that AI saves time. The offline assessment remains the default.

## What counts as evidence

- **Transport.** The offline suite sends real HTTP requests to a loopback stub. An optional [live test](../tests/live_model.py) exercises a real model using only the public fixtures.
- **Shape.** Accept exactly two bounded fields. Reject tool calls, unexpected keys, incomplete responses, redirects and oversized replies. The service receives no source code, asset names, package names, paths, advisory prose or reviewer notes.
- **Authority.** The smoke test compares all baseline fields before and after inference. A draft can never supply an approval, adjust a priority or replace the control.
- **Usefulness.** A passing live check means at least one well-formed response and unchanged baseline data. Neither a schema nor word overlap can determine whether a recommendation is safe. Review the original evidence, consider consequences and document the reason for using or discarding each draft.

## Running with confidential data

The default path is offline. If local inference is authorised, use a trusted installation with [cloud features disabled](https://docs.ollama.com/faq) and review the service’s logging configuration. The CLI connects directly to `127.0.0.1:11434/api/chat`, makes at most three requests, limits each response to 16 KiB and stops inference after the first rejection or service failure. It does not authenticate the loopback service. See the [API contract](https://docs.ollama.com/capabilities/structured-outputs) and [threat model](security-review.md).

## Next evaluation

Keep the three public cases for regression tests. Add a separate, independently reviewed set of fictional cases with expected evidence and prohibited assumptions. Compare the baseline against model-assisted review on factual errors, omitted safeguards and time to decision before claiming any improvement.

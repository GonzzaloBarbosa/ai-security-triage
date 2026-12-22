# Risk policy v1

The score orders a review queue for one asset. The operational owner supplies two ordinal estimates and a short explanation. Scanner severity remains separate. A missing dependency severity stays `UNKNOWN`.

| Rating | Likelihood in the deployment | Consequence for the asset |
| ---: | --- | --- |
| 1 | Isolated path or exceptional preconditions | Local, easily reversible inconvenience |
| 2 | Plausible during normal partner or staff access | Recoverable service disruption or rework |
| 3 | Routine exposure with few preconditions | Material integrity, confidentiality or availability loss |

## Decision matrix

| Likelihood ↓ / Impact → | 1 | 2 | 3 |
| --- | --- | --- | --- |
| 1 | 1 Low | 2 Low | 3 Medium |
| 2 | 2 Low | 4 Medium | 6 High |
| 3 | 3 Medium | 6 High | 9 High |

The product is an ordering convention. It has no probabilistic or monetary interpretation. Equal scores sort by evidence key. Unrated items appear after scored items and block the gate. There is no automatic conversion from a scanner label or CVSS score.

**High** requires a hold for investigation. **Medium** requires a proposed change and retest. **Low** requires a documented disposition. A high-impact event with exceptional preconditions may warrant escalation even at medium priority. An authorised person owns that judgement.

## Accepted inputs

- [Bandit JSON](https://bandit.readthedocs.io/en/latest/formatters/json.html) with an empty `errors` array and a `results` array. Use relative filenames with ASCII letters, numbers, underscores, dots, slashes or hyphens. The key is `bandit:<test_id>:<path>:<line>`.
- [pip-audit JSON](https://github.com/pypa/pip-audit) as a dependency list or an object containing `dependencies`. Each dependency needs a name, version and vulnerability list. Each advisory needs an ID and `fix_versions` list, which can be empty. Keys are `pip-audit:<advisory>:<package>@<version>`. Different advisory identifiers are distinct, even if they are aliases.
- [Context](../examples/context.json) with an asset identifier and a map of exact keys. Each mapped item has two integer ratings and a printable, single-line basis of 12 to 300 characters. Numeric strings, booleans and fractions fail validation.

The importer reads up to 2,000,000 bytes per file and accepts up to 1,000 combined observations. It deliberately supports a small export subset. Keep original files in a private evidence store. The sample reports and the DEMO-001 identifier are fictional.

## Reconciliation exercise

1. Run the default example with `--gate`. Confirm exit 1 and the score of 6.
2. In a private copy of the Bandit report, remove **both** observations of B501 to simulate fresh evidence following remediation.
3. Rerun with the original context and a new destination. The unmatched assessment still holds the gate. A missing result might indicate reduced scan coverage.
4. After confirming coverage and recording a retest, remove the obsolete B501 rating in a copy of the context. Rerun into another fresh directory. The remaining scores are 4 and 1, so there is no automatic hold. A person still has to review the change.

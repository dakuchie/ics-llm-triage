# ics-llm-triage

Code, prompts, model ratings and results for the paper:

> David O. Akuchie. *Large language models recall but do not reliably predict exploitation of industrial control system vulnerabilities: a time-split evaluation against CVSS, EPSS and SSVC.*

## What is here

| Folder | Contents |
|---|---|
| `rating/` | Main (second) run: `rate.py`, the two system prompts, every prompt (`tasks_40.jsonl`) and every rating from Claude Haiku 5.5 and Claude Sonnet 5.5 |
| `number_only/` | Recall test that gives the models CVE numbers alone: script and answers |
| `first_prompts_repeated/` | The first run's prompts repeated on the new memorisation set: prompts, ratings and scoring |
| `first_run/` | First run: parsing and rating code, parsed advisories and ratings (Haiku 5.5 and Sonnet 5.6). A parsing error left most vulnerability descriptions blank in these prompts; see Section 3.5 of the paper |
| `config/` | Reference water utility (`utility.json`) and the 140 memorisation-set advisories |
| `data/` | KEV catalog as of December 23, 2026, GitHub proof-of-concept dates, ATT&CK for ICS, the date each CVE entered its advisory, and the CSAF commit used |
| `scripts/` | Parsing, prompt building, scoring and figures |
| `results/`, `figures/` | Scores reported in the paper; figures at 600 dpi with their data |

## Reproduce the results

Needs Python 3.9+ and about 2 GB of disk. Run from this folder:

    pip install -r requirements.txt
    sh scripts/fetch_data.sh
    python3 scripts/score.py
    python3 scripts/figures_1_2.py
    python3 scripts/figure_3.py

`score.py` uses the saved ratings, so no model access is needed. It rewrites `results/results.json`; random seeds are fixed.

| Key in `results.json` | In the paper |
|---|---|
| `SQ1` | Predicting exploitation (Section 4.1, Tables 4 and 5, Figure 1) |
| `memorisation` | Identifiers hidden and shown, second run (Section 4.2, Table 6) |
| `SQ2` | Consequence ratings (Section 4.3) |
| `SQ3`: `SQ3a`, `SQ3b` | EPSS-weighted and public-evidence budget tests (Section 4.4, Figure 3) |
| `SQ4` | Alternatives to patching (Section 4.5, Table 7) |

Other checks:

    python3 scripts/facts.py                     # counts, API cost, effect of the EPSS date
    python3 scripts/old_dated.py                 # first run in Table 6
    python3 first_prompts_repeated/score.py      # first run's prompts repeated
    python3 first_prompts_repeated/shift.py      # change in ratings when identifiers are shown

`number_only/probe.py` prints the recall results from the saved answers; if `probe.jsonl` is removed it calls the models again.

The first run's code reads `first_run/results/advisory_cves.json`, stored here compressed. To use that code, unpack it first:

    gunzip -k first_run/results/advisory_cves.json.gz

## Collect new ratings

`rating/rate.py` calls Claude models through the Claude Code command-line tool, which must be installed and signed in. Finished calls are skipped, so move the saved files out of `rating/ratings/` first. New ratings may differ from these.

`scripts/build_tasks.py` rebuilds the prompts. `scripts/entry_dates.py` rebuilds `data/entry_dates.json`; it also needs the CVE List record of each CVE in `data/need_cve.txt`, saved as JSON files in `data/cve/`.

In the ratings, `e` is the exploitation rating and `c` the consequence rating, both 0 to 4.

## Data sources

CISA CSAF advisories and KEV catalog; FIRST EPSS scores (Empirical Security daily files); CVE List; PoC-in-GitHub index; MITRE ATT&CK for ICS. These keep their owners' terms.

`data/attack.json`: © The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation.

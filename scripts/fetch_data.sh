#!/bin/sh
# Download the public inputs that are too large for this repository into data/. Run from the repository root.
# CSAF advisories: the exact commit used in the paper. EPSS: daily files, about 1.2 GB.
set -e; mkdir -p data/ep data/csaf
git -C data/csaf init -q
git -C data/csaf fetch -q --depth 1 https://github.com/cisagov/CSAF.git "$(cat data/CSAF_COMMIT.txt)"
git -C data/csaf checkout -q FETCH_HEAD
python3 - <<'P' | (cd data/ep && xargs -P 8 -n 1 curl -fsSO)
import datetime as D
d=D.date(2023,1,1)
while d<=D.date(2026,12,23): print(f"https://raw.githubusercontent.com/empiricalsec/epss_scores/main/{d.year}/epss_scores-{d}.csv.gz"); d+=D.timedelta(1)
P

# Policy compiler gold suite

Sample SOPs (`*.txt`) with the rules a correct extraction must find
(`expected/*.json`, scored on rule type, threshold, severity and scope).

`recorded/<sha256 of the text>.json` holds hand-written reference
extractions used by the tests and by `UECP_COMPILER_RECORDED_DIR` for
offline demos. They are not model output.

Measure a real model against the suite (needs Claude API credentials):

    uv run python scripts/eval_compiler.py            # Claude
    uv run python scripts/eval_compiler.py --recorded # pipeline self-check

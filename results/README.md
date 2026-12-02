# Result files

The JSON files in this directory are the source of truth for every number in
`paper/experimental_log.md`. That log is generated from them by
`python scripts/build_experiment_log.py`; the figures in `figures/` come from
`python scripts/make_figures.py`.

- `anthropic_claude-sonnet-5-5/`, `gemini_gemini-3.8-flash/`: real-model runs,
  one JSON file per experimental condition, holding per-episode records.
- `grid_main.json`, `sweep.json`, `inj_on.json`, `inj_off.json`,
  `mock_feizi_base.json`, `mock_feizi_boost.json`: mock-model runs.

## Run logs

`gemini_run.log` and `gemini_feizi_boost.log` record failed free-tier attempts
(exit -1, HTTP 429 quota exceeded) at the Gemini Feizi-boosted condition. Those
runs were repeated on the paid tier;
`gemini_gemini-3.8-flash/real_feizi_boost.json` holds the completed 10-episode
rerun. The logs are kept for provenance only and contribute no numbers.

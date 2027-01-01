# Contributing to brill-brain

Thank you for helping make local, silence-first agent memory better.

## Core principles

1. **Zero required runtime dependencies.** Core `brill-brain` runs on Python 3.11+ stdlib and SQLite WAL/FTS5 only. Any optional ML capability belongs strictly under `[project.optional-dependencies]` (`semantic`) and must remain off by default.
2. **Silence is the default.** Changes to retrieval must preserve zero-token abstention on utility prompts, lexical decoys, expired overrides, tentative guesses, and unresolved disputes.
3. **Verifiable privacy and hygiene.** Never commit personal names, employer/client references, API keys, or local paths in tests, docs, or examples. Every PR must pass `tools/hygiene_check.py`.

## Running checks locally

```sh
python3 -m pip install -e ".[test]"
pytest -q
python3 tools/hygiene_check.py
python3 examples/acme_quickstart.py
```

To verify the offline installer end to end:

```sh
python3 tools/bundle.py --out /tmp/brill-dist
python3 tools/hygiene_check.py --wheel /tmp/brill-dist/brill_brain-*.whl --installer /tmp/brill-dist/install-brill-brain-*.sh
```

## Pull requests

- Keep PRs focused and include regression tests for bug fixes.
- Ensure CI passes on both Linux and macOS (Python 3.11, 3.12, 3.13).

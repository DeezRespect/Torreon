# Contributing to Torreon

Thanks for helping. Torreon aims to stay **small, passive and explainable**; contributions that keep it that way are very welcome.

## Getting set up

```bash
git clone https://github.com/DeezRespect/Torreon && cd Torreon
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
make check
```

Without `make` (Windows), run the same steps: `ruff check .`, `ruff format --check .`, `mypy src` and `pytest`.
The project page is built with `python tools/build_site.py`, and its screenshots with `python tools/screenshots.py`. The
build also writes the page's security headers, so run it after changing the page or the sample reports.

## Workflow

1. Open an issue first for new checks or behaviour changes, so we can agree on scope and severity.
2. Create a branch: `feat/<short-name>`, `fix/<short-name>` or `docs/<short-name>`.
3. Keep pull requests focused. Add or update tests for every behaviour change.
4. Run `make check` (ruff, mypy, pytest) and `make docs` if you touched checks or controls.
5. Use [Conventional Commits](https://www.conventionalcommits.org/) (`feat: add CAA record check`).

## Adding a check

Read [docs/architecture.md](docs/architecture.md#adding-a-check). Every check must:

- be **passive**: only requests a normal browser or mail server would make;
- return evidence a reader can verify, a concrete recommendation and at least one mapped control;
- have tests for the passing case and each failure severity;
- have its texts in Spanish (see below);
- use the next free ID in its category (`TRN-006`, `HDR-006`, …). IDs are never reused.

### Choosing a severity

| Severity | Use when |
|---|---|
| Critical | Users are exposed right now (expired/untrusted certificate). |
| High | Trivially exploitable or widely abused (spoofable mail domain, no HTTPS redirect). |
| Medium | A missing defence-in-depth layer (no CSP, DMARC `p=none`). |
| Low | Hardening or hygiene gaps (version banners, no `security.txt`). |

## Texts and translations

English text is the key. Wrap it in `_("…")`, or in `Msg("… {value}", value=…)` when a check adds a value to it, and add
the translation to `src/torreon/locales/es.json`. The Spanish is Rioplatense: "vos" for instructions, infinitives for
buttons and fixes. `python tools/check_translations.py` lists what is missing, and the tests fail until it is there.

To add a language, copy `es.json` with its code as the name, translate the values and add it to `LANGUAGES` in
`src/torreon/i18n.py`.

## Code style

Ruff handles linting and formatting (`ruff format`). Public functions have type hints and a docstring when the intent is not obvious.

## Code of conduct

This project follows the [Code of Conduct](CODE_OF_CONDUCT.md).

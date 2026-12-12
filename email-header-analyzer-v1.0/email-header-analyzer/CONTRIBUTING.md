# Contributing

Thanks for taking a look! This started as a student project, so issues and pull requests of any size are welcome.

## Getting set up

```bash
python -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate
pip install -r requirements.txt
python -m unittest discover tests
```

## Adding a check

1. Add a `check_*` function in `analyzer.py` that returns findings (look at an existing one for the shape).
2. Register it in `analyze()`.
3. Add a sample `.eml` to `samples/` that triggers it, and its expected flags to `tests/answer_key.json`.
4. Run the tests.

## Samples must be fake

Never commit real email headers. Use `example.com` / `example.org` style domains and the
RFC 5737 documentation IP ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`).
Real headers contain names, addresses and internal hostnames.

## Reporting a bug

Open an issue with the (anonymised) headers that gave a wrong result, what the analyzer said, and
what you expected.

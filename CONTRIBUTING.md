# Contributing

Read [AGENTS.md](AGENTS.md) and the [roadmap](docs/ROADMAP.md) before proposing a
change. Keep Phase 0/1 focused on diagnostic feasibility and prefer the standard
library. Follow the [README](README.md) to create a virtual environment and
install `.[dev]`.

Run `python -m pytest`, `python -m ruff check .`, and
`python -m ruff format --check .`. Add or update simulated tests for changes to
protocol or safety behavior. Report actual checks and anything unverified.
Do not include real mail, credentials, or live diagnostics in contributions.
Any live validation requires a dedicated test account and an explicit opt-in.

# Contributing to `mcp-lock`

Thank you for helping secure the Model Context Protocol ecosystem! Contributions, bug reports, security disclosures, and documentation improvements are welcome.

## Development Setup

`mcp-lock` requires **Python 3.12+**.

```bash
git clone https://github.com/faseehabdullahdev/mcp-lock.git
cd mcp-lock

# Using uv (recommended)
uv sync --extra dev

# Or standard venv + pip
python -m venv .venv
source .venv/bin/activate  # Windows PowerShell: .venv\Scripts\Activate.ps1
pip install -e ".[dev]"
```

## Quality Checks

Before opening a pull request, verify that linting, formatting, and the full test suite pass with zero warnings:

```bash
ruff check .
ruff format --check .
pytest -v
```

If you modify `Dockerfile` or `docker-compose.yml`, also validate the Compose configuration:

```bash
docker compose config -q
docker build -t mcp-lock:local .
```

## Pull Request Guidelines

1. Keep changes focused and include unit or end-to-end regression tests under `tests/`.
2. Preserve documentation and type annotations (`pydantic` v2 models and strict validation).
3. Never commit `.db`, `*.lock.json`, `.env`, or local virtual environment files.
4. For security-sensitive bugs (HMAC verification, header spoofing, SSRF, or sandbox/proxy bypasses), please avoid posting public exploit details before a fix is ready.

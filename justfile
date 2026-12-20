_default:
    @just --list

# Lint Python and GitHub Actions workflows, including the offline audit.
lint: lint-static audit

# Run Ruff and Arbitre.
lint-static:
    ruff check .
    arbitre --strict-exit

# Audit GitHub Actions; use 'online' with GH_TOKEN for GitHub API checks.
audit mode="offline":
    zizmor --pedantic {{ if mode == "online" { "--format=github" } else { "--offline" } }} .github/workflows

# Format Python code and GitHub Actions workflows.
fmt:
    ruff format .
    biome format --write .

# Check formatting without changing files.
fmt-check:
    ruff format --check .
    biome format .

# Run the test suite.
test:
    python3 -m unittest -v

# Type-check Python code.
typecheck:
    ty check

# Run lint, formatting checks, type checks, and tests.
quality: lint-static fmt-check typecheck test

# Run quality checks and the offline workflow audit.
check: quality audit

# Refresh both rule groups.
refresh: refresh-rex refresh-syncthing

# Refresh Rex relay rules.
refresh-rex:
    python3 generate.py rex

# Refresh Syncthing relay rules.
refresh-syncthing:
    python3 generate.py syncthing

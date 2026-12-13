#!/bin/bash
set -e

# Colors
GREEN='\033[0;32m'
RED='\033[0;31m'
YELLOW='\033[0;33m'
NC='\033[0m'

# Parse arguments
CHECK_MODE=0
for arg in "$@"; do
    case $arg in
        --check)
            CHECK_MODE=1
            shift
            ;;
    esac
done

echo "[INFO] Starting Pre-commit Checks..."

# Project Structure Validation
echo -e "\n${GREEN}[0a/9] Validating project structure...${NC}"
STRUCTURE_OK=1

# Check that we're in repo root
if [ ! -d "tenuo-core" ] || [ ! -d "tenuo-python" ]; then
    echo -e "${RED}  ✗ Must run from repository root${NC}"
    STRUCTURE_OK=0
fi

# Check pyproject.toml is in the right place (not repo root)
if [ -f "pyproject.toml" ]; then
    echo -e "${RED}  ✗ pyproject.toml found in repo root - should only be in tenuo-python/${NC}"
    echo -e "${RED}  → This causes CI to fail with 'does not appear to be a Python project'${NC}"
    STRUCTURE_OK=0
fi

# Check tenuo-python has pyproject.toml
if [ ! -f "tenuo-python/pyproject.toml" ]; then
    echo -e "${RED}  ✗ tenuo-python/pyproject.toml not found${NC}"
    STRUCTURE_OK=0
fi

# Check tenuo-core has Cargo.toml
if [ ! -f "tenuo-core/Cargo.toml" ]; then
    echo -e "${RED}  ✗ tenuo-core/Cargo.toml not found${NC}"
    STRUCTURE_OK=0
fi

if [ "$STRUCTURE_OK" = "0" ]; then
    echo -e "${RED}  → Project structure validation failed!${NC}"
    exit 1
fi
echo "  → Project structure valid"

# 0. Cargo.lock Sync Check
echo -e "\n${GREEN}[0/9] Checking Cargo.lock sync...${NC}"
cd tenuo-core
if ! cargo check --locked 2>/dev/null; then
    echo -e "${RED}  → Cargo.lock out of sync! Regenerating...${NC}"
    cargo generate-lockfile
    echo -e "${YELLOW}  → Cargo.lock updated. Will be included in commit.${NC}"
fi
cd ../tenuo-python
if ! cargo check --locked 2>/dev/null; then
    echo -e "${RED}  → Cargo.lock out of sync! Regenerating...${NC}"
    cargo generate-lockfile
    echo -e "${YELLOW}  → Cargo.lock updated. Will be included in commit.${NC}"
fi
cd ..
echo "  → Cargo.lock files in sync"

# 1. Rust Formatting
echo -e "\n${GREEN}[1/9] Formatting Rust Code...${NC}"
if [ "$CHECK_MODE" = "1" ]; then
    # CI mode: fail if not formatted
    echo "  → Checking format (CI mode)..."
    cd tenuo-core
    cargo fmt --all -- --check
    cd ../tenuo-python
    cargo fmt --all -- --check
    cd ..
    echo "  → Format check passed"
else
    # Local mode: auto-format
    cd tenuo-core
    cargo fmt --all
    cd ../tenuo-python
    cargo fmt --all
    cd ..
    echo "  → Rust code formatted"
fi

# 2. Rust Linting (Clippy)
echo -e "\n${GREEN}[2/9] Running Clippy...${NC}"
cd tenuo-core
cargo clippy --all-targets --all-features -- -D warnings
cd ..

# 3. Rust Tests (all tests including integration tests)
echo -e "\n${GREEN}[3/9] Running Rust Tests...${NC}"
cd tenuo-core
echo "  → Running unit tests..."
cargo test --lib
echo "  → Running doc tests..."
cargo test --doc
echo "  → Running integration tests..."
cargo test --test invariants
cargo test --test integration
cargo test --test security
cargo test --test cel_stdlib
cargo test --test revocation
cargo test --test parental_revocation
cargo test --test test_object_extraction
cargo test --test red_team
cargo test --test attenuation_soundness
# Note: enrollment_flow requires network access, skipped locally
cd ..

# 4. Security Audit (optional - skip with SKIP_AUDIT=1)
if [ "${SKIP_AUDIT:-0}" = "1" ]; then
    echo -e "\n${GREEN}[4/9] Skipping Security Audit (SKIP_AUDIT=1)${NC}"
else
    echo -e "\n${GREEN}[4/9] Running Security Audit...${NC}"
    cd tenuo-core
    if ! command -v cargo-audit &> /dev/null; then
        echo "Installing cargo-audit..."
        cargo install cargo-audit --locked
    fi
    cargo audit || echo "  → Audit warnings (non-blocking)"
    cd ..
fi

# 5. Python Checks (if venv exists)
if [ -d ".venv" ]; then
    echo -e "\n${GREEN}[5/8] Running Python Checks...${NC}"
    source .venv/bin/activate
    # Unset CONDA_PREFIX to avoid maturin error if both are set
    unset CONDA_PREFIX
    cd tenuo-python
    
    echo "  → Building and installing Rust extension..."
    maturin develop
    
    # Ensure the Python wrapper is importable (maturin develop doesn't always create .pth file)
    SITE_PACKAGES=$(python3 -c "import sysconfig; print(sysconfig.get_path('purelib'))")
    echo "$(pwd)" > "${SITE_PACKAGES}/tenuo.pth"
    
    echo "  → Linting with ruff..."
    if [ "$CHECK_MODE" = "1" ]; then
        ruff check . --no-fix
    else
        ruff check . --fix
    fi
    
    echo "  → Verifying tenuo_core extension..."
    python3 -c "import tenuo_core; print(f'✓ Found tenuo_core at {tenuo_core.__file__}')" || { echo "❌ Failed to import real tenuo_core"; exit 1; }

    echo "  → Type checking with mypy..."
    mypy  # Uses mypy.ini config (files = tenuo/)
    
    echo "  → Running doctests..."
    python -m pytest --doctest-modules tenuo/ --ignore=tenuo/venv || echo "  → Some doctests failed (non-blocking)"
    
    echo "  → Running tests with pytest..."
    python -m pytest -v -m "not temporal_live"
    
    cd ..
else
    echo -e "\n${RED}[5/9] Skipping Python checks (no .venv found)${NC}"
    echo "To enable Python checks:"
    echo "  1. python3 -m venv .venv"
    echo "  2. source .venv/bin/activate"
    echo "  3. uv pip install maturin pytest ruff mypy langchain langchain-core langchain-openai fastapi uvicorn pydantic PyYAML types-PyYAML types-requests"
    echo "  4. cd tenuo-python && maturin develop"
fi

# 6. Explorer Tests (if node_modules exists)
if [ -d "tenuo-explorer/node_modules" ]; then
    echo -e "\n${GREEN}[6/9] Running Explorer Tests...${NC}"
    cd tenuo-explorer
    npm test -- --run
    cd ..
else
    echo -e "\n${RED}[6/9] Skipping Explorer tests (no node_modules found)${NC}"
    echo "To enable Explorer tests:"
    echo "  1. cd tenuo-explorer && npm install"
fi

# 7. Explorer Build Sync Check
if [ -d "tenuo-explorer/node_modules" ]; then
    echo -e "\n${GREEN}[7/9] Checking Explorer build sync...${NC}"
    cd tenuo-explorer
    
    # Build explorer (rebuilds WASM too if needed)
    npm run build > /dev/null 2>&1
    
    cd ..
    
    # Compare index.html to detect if assets have changed
    if [ -f "docs/explorer/index.html" ]; then
        DIST_HASH=$(cat tenuo-explorer/dist/index.html | sha256sum | cut -d' ' -f1)
        DOCS_HASH=$(cat docs/explorer/index.html | sha256sum | cut -d' ' -f1)
        
        if [ "$DIST_HASH" != "$DOCS_HASH" ]; then
            if [ "$CHECK_MODE" = "1" ]; then
                echo -e "${RED}  ✗ docs/explorer is out of sync with tenuo-explorer/dist${NC}"
                echo -e "${RED}  → Run: rm -rf docs/explorer && cp -r tenuo-explorer/dist docs/explorer${NC}"
                exit 1
            else
                echo -e "${YELLOW}  → docs/explorer out of sync, updating...${NC}"
                rm -rf docs/explorer
                cp -r tenuo-explorer/dist docs/explorer
                echo "  → docs/explorer updated"
            fi
        else
            echo "  → docs/explorer in sync"
        fi
    else
        echo -e "${YELLOW}  → docs/explorer doesn't exist, creating...${NC}"
        mkdir -p docs/explorer
        cp -r tenuo-explorer/dist/* docs/explorer/
        echo "  → docs/explorer created"
    fi
else
    echo -e "\n${YELLOW}[7/9] Skipping Explorer build sync (no node_modules)${NC}"
fi

# 8. Version Sync Check
echo -e "\n${GREEN}[8/9] Checking version sync...${NC}"

# Extract versions (normalize Python pre-release format to match Rust)
PYPROJECT_VER=$(grep '^version = ' tenuo-python/pyproject.toml | head -1 | sed 's/version = "\(.*\)"/\1/' | sed 's/a/-alpha./' | sed 's/b/-beta./')
PYTHON_INIT_VER=$(grep '^__version__ = ' tenuo-python/tenuo/__init__.py | head -1 | sed 's/__version__ = "\(.*\)"/\1/' | sed 's/a/-alpha./' | sed 's/b/-beta./')
PYTHON_CARGO_VER=$(grep '^version = ' tenuo-python/Cargo.toml | head -1 | sed 's/version = "\(.*\)"/\1/')
CORE_CARGO_VER=$(grep '^version = ' tenuo-core/Cargo.toml | head -1 | sed 's/version = "\(.*\)"/\1/')
WASM_CARGO_VER=$(grep '^version = ' tenuo-wasm/Cargo.toml | head -1 | sed 's/version = "\(.*\)"/\1/')

VERSION_MISMATCH=0
if [ "$PYPROJECT_VER" != "$PYTHON_INIT_VER" ]; then
    echo -e "${RED}  ✗ Version mismatch: pyproject.toml ($PYPROJECT_VER) vs tenuo.__version__ ($PYTHON_INIT_VER)${NC}"
    VERSION_MISMATCH=1
fi
if [ "$PYPROJECT_VER" != "$PYTHON_CARGO_VER" ]; then
    echo -e "${RED}  ✗ Version mismatch: pyproject.toml ($PYPROJECT_VER) vs tenuo-python/Cargo.toml ($PYTHON_CARGO_VER)${NC}"
    VERSION_MISMATCH=1
fi
if [ "$PYPROJECT_VER" != "$CORE_CARGO_VER" ]; then
    echo -e "${RED}  ✗ Version mismatch: pyproject.toml ($PYPROJECT_VER) vs tenuo-core/Cargo.toml ($CORE_CARGO_VER)${NC}"
    VERSION_MISMATCH=1
fi
if [ "$PYPROJECT_VER" != "$WASM_CARGO_VER" ]; then
    echo -e "${RED}  ✗ Version mismatch: pyproject.toml ($PYPROJECT_VER) vs tenuo-wasm/Cargo.toml ($WASM_CARGO_VER)${NC}"
    VERSION_MISMATCH=1
fi

if [ "$VERSION_MISMATCH" = "1" ]; then
    echo -e "${RED}  → Fix version mismatches before committing!${NC}"
    exit 1
fi
echo "  → All versions in sync: $PYPROJECT_VER"

# 9. Test Vector Sync Check
echo -e "\n${GREEN}[9/9] Checking Test Vector sync...${NC}"
cd tenuo-core
GENERATED=$(cargo run --features test-vectors --bin generate_test_vectors 2>/dev/null)
COMMITTED=$(cat ../docs/spec/test-vectors.md)
cd ..

if ! diff -b <(echo "$GENERATED") <(echo "$COMMITTED") > /dev/null 2>&1; then
    if [ "$CHECK_MODE" = "1" ]; then
        echo -e "${RED}  ✗ docs/spec/test-vectors.md is out of sync with generator${NC}"
        echo -e "${RED}  → Run: cd tenuo-core && cargo run --features test-vectors --bin generate_test_vectors > ../docs/spec/test-vectors.md${NC}"
        diff -u <(echo "$COMMITTED") <(echo "$GENERATED") | head -100
        exit 1
    else
        echo -e "${YELLOW}  → docs/spec/test-vectors.md out of sync, regenerating...${NC}"
        cd tenuo-core
        cargo run --features test-vectors --bin generate_test_vectors > ../docs/spec/test-vectors.md 2>/dev/null
        cd ..
        echo "  → docs/spec/test-vectors.md updated"
    fi
else
    echo "  → Test vectors in sync"
fi

echo -e "\n${GREEN}[OK] All checks passed! You are ready to commit.${NC}"

# Usage hint
if [ "$CHECK_MODE" = "0" ]; then
    echo -e "${YELLOW}Tip: Use './scripts/check.sh --check' for CI mode (fails on unformatted code)${NC}"
fi

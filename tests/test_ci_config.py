"""Validation tests for Day 28 DevSecOps CI/CD Workflows & Static Safety Gates."""

from __future__ import annotations

import ast
from pathlib import Path
import tomllib
import yaml

PROJECT_ROOT = Path(__file__).resolve().parent.parent


def test_github_ci_workflow_structure_and_matrix() -> None:
    """Verify .github/workflows/ci.yml defines lint, security, multi-OS matrix, and docker build."""
    ci_path = PROJECT_ROOT / ".github" / "workflows" / "ci.yml"
    assert ci_path.exists(), ".github/workflows/ci.yml must exist"

    workflow = yaml.safe_load(ci_path.read_text(encoding="utf-8"))
    assert "jobs" in workflow

    jobs = workflow["jobs"]
    for required_job in ("lint-and-typecheck", "security-scan", "test-matrix", "docker-build-verify"):
        assert required_job in jobs, f"Missing CI job '{required_job}'"

    lint_steps = "\n".join(s.get("run", "") for s in jobs["lint-and-typecheck"]["steps"])
    assert "ruff check" in lint_steps
    assert "mypy " in lint_steps

    sec_steps = "\n".join(s.get("run", "") for s in jobs["security-scan"]["steps"])
    assert "bandit " in sec_steps

    matrix = jobs["test-matrix"]["strategy"]["matrix"]
    assert set(matrix["os"]) >= {"ubuntu-latest", "windows-latest"}
    assert set(matrix["python-version"]) >= {"3.10", "3.11", "3.12"}

    assert set(jobs["docker-build-verify"]["needs"]) == {
        "lint-and-typecheck",
        "security-scan",
        "test-matrix",
    }


def test_forensic_gate_workflow_exists_and_valid() -> None:
    """Verify .github/workflows/forensic-gate.yml runs offline ingest CLI replay."""
    gate_path = PROJECT_ROOT / ".github" / "workflows" / "forensic-gate.yml"
    assert gate_path.exists()
    data = yaml.safe_load(gate_path.read_text(encoding="utf-8"))
    steps_text = "\n".join(
        s.get("run", "") for s in data["jobs"]["forensic-replay-check"]["steps"]
    )
    assert "python -m ingest.cli" in steps_text


def test_pyproject_devsecops_configuration() -> None:
    """Verify pyproject.toml configures Ruff, Mypy, Bandit, Pytest, and cloudpulse-ingest."""
    pyproject_path = PROJECT_ROOT / "pyproject.toml"
    assert pyproject_path.exists()
    cfg = tomllib.loads(pyproject_path.read_text(encoding="utf-8"))

    assert cfg["project"]["scripts"]["cloudpulse-ingest"] == "ingest.cli:main"
    assert "dev" in cfg["project"]["optional-dependencies"]
    assert "ruff" in cfg["tool"]
    assert "mypy" in cfg["tool"]
    assert "bandit" in cfg["tool"]
    assert cfg["tool"]["pytest"]["ini_options"]["testpaths"] == ["tests"]


def test_static_ast_safety_across_production_packages() -> None:
    """Verify production Python modules compile cleanly with zero asserts or unsafe calls."""
    packages = ("api", "engine", "cloud", "ingest", "observability", "dashboard")
    checked_files = 0

    for pkg in packages:
        for py_file in sorted((PROJECT_ROOT / pkg).rglob("*.py")):
            if "__pycache__" in py_file.parts:
                continue
            src = py_file.read_text(encoding="utf-8")
            tree = ast.parse(src, filename=str(py_file))
            checked_files += 1

            for node in ast.walk(tree):
                assert not isinstance(node, ast.Assert), (
                    f"{py_file}:{node.lineno} contains bare assert outside tests (Bandit B101)"
                )
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                    if node.func.attr in ("system", "popen"):
                        raise AssertionError(f"Unsafe shell call {node.func.attr} at {py_file}:{node.lineno}")
                    if node.func.attr == "load" and getattr(node.func.value, "id", "") == "yaml":
                        raise AssertionError(f"Unsafe yaml.load without SafeLoader at {py_file}:{node.lineno}")

    assert checked_files >= 20

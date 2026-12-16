"""
Smoke test for generate_reports.py: feed it minimal scan outputs in a temp
REPORT_DIR and assert it produces index.html + per-tool reports without error.

Run with:  pytest test/python/
"""
import json, os, subprocess, sys
from pathlib import Path

GEN = Path(__file__).resolve().parents[2] / "resources/com/dfos/devsecops/generate_reports.py"


def test_generates_dashboard(tmp_path):
    rd = tmp_path / "reports"
    rd.mkdir()
    # Minimal valid-ish inputs.
    (rd / "gitleaks-report.json").write_text("[]")
    (rd / "semgrep.json").write_text(json.dumps({"results": [], "errors": [], "version": "1.0"}))
    (rd / "trivy-report.json").write_text(json.dumps({"Results": []}))
    (rd / "sbom-gate-status.txt").write_text("PASSED - no CRITICAL vulnerabilities")

    env = dict(os.environ, REPORT_DIR=str(rd), BUILD_NUMBER="1",
               WORKSPACE=str(tmp_path), SONAR_PROJECT_KEY="Demo", SONAR_DASHBOARD_URL="")
    subprocess.run([sys.executable, "-I", str(GEN)], env=env, check=True)

    assert (rd / "index.html").is_file()
    assert (rd / "gitleaks-report.html").is_file()
    assert (rd / "sbom-vuln-report.html").is_file()
    html = (rd / "index.html").read_text()
    assert "DFOS Security" in html
    # Hardened: no hardcoded sonar IP leaks into output when dashboardUrl is empty.
    assert "103.25.175.146" not in html

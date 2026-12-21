"""
runner.py - Runs the generated pytest file and returns the results as a list.
"""
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path


def run_tests(test_file: Path, report_dir: Path, cwd: Path) -> list:
    report_dir.mkdir(exist_ok=True)
    xml_path = report_dir / "results.xml"
    if xml_path.exists():
        xml_path.unlink()

    proc = subprocess.run(
        [
            sys.executable, "-m", "pytest", str(test_file),
            "-q", "--tb=short", "-p", "no:cacheprovider",
            f"--junitxml={xml_path}",
        ],
        cwd=cwd,
        capture_output=True,
        text=True,
    )

    if not xml_path.exists():
        raise RuntimeError("pytest did not produce results:\n" + proc.stdout + proc.stderr)

    results = []
    for tc in ET.parse(xml_path).iter("testcase"):
        name = tc.get("name", "")
        case_id = name[name.find("[") + 1:-1] if "[" in name else name

        failure = tc.find("failure")
        error = tc.find("error")
        if failure is not None:
            status, message = "failed", failure.get("message", "")
        elif error is not None:
            status, message = "error", error.get("message", "")
        else:
            status, message = "passed", ""

        results.append({"id": case_id, "status": status, "message": message})
    return results
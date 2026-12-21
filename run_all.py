"""
run_all.py - ONE command starts everything.

    python run_all.py        -> starts the target API and the Streamlit screen, opens the browser
    python run_all.py cli    -> starts the target API and runs main.py in the terminal

It finds the project's venv by itself, so you do not need to activate it first.
Press Ctrl + C once to stop everything.
"""
import os
import subprocess
import sys
import time
import webbrowser
from pathlib import Path

HERE = Path(__file__).resolve().parent
# Works even if this file was saved inside target_api by mistake
ROOT = HERE.parent if HERE.name == "target_api" else HERE
API_DIR = ROOT / "target_api"
VENV_DIR = ROOT / "venv"
BASE_URL = "http://127.0.0.1:8000"
UI_URL = "http://localhost:8501"


def use_project_venv():
    """If this was started with another Python, restart it with the venv's Python."""
    venv_python = VENV_DIR / "Scripts" / "python.exe"
    if not venv_python.exists():
        venv_python = VENV_DIR / "bin" / "python"
    if not venv_python.exists():
        return  # no venv found, keep using the current Python

    already_inside = os.path.normcase(os.path.abspath(sys.prefix)) == os.path.normcase(str(VENV_DIR))
    if already_inside:
        return

    print("Using the project's venv...")
    try:
        code = subprocess.call([str(venv_python), str(Path(__file__).resolve()), *sys.argv[1:]])
    except KeyboardInterrupt:
        code = 0
    sys.exit(code)


def wait_for_api(timeout: int = 30) -> bool:
    import httpx

    start = time.time()
    while time.time() - start < timeout:
        try:
            httpx.get(f"{BASE_URL}/openapi.json", timeout=2)
            return True
        except Exception:
            time.sleep(0.5)
    return False


def stop(process):
    if process and process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()


def main():
    use_project_venv()

    if not (API_DIR / "app.py").exists():
        print(f"Could not find {API_DIR / 'app.py'}")
        print("Check that app.py is inside the target_api folder.")
        return

    mode = sys.argv[1] if len(sys.argv) > 1 else "ui"
    api = ui = None

    try:
        print("Starting target API...")
        api = subprocess.Popen(
            [sys.executable, "-m", "uvicorn", "app:app", "--port", "8000"],
            cwd=API_DIR,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        if not wait_for_api():
            print("Target API did not start. Is port 8000 already in use?")
            print("Close any other terminal running uvicorn, then try again.")
            return
        print(f"Target API is running at {BASE_URL}")

        if mode == "cli":
            subprocess.run([sys.executable, "main.py"], cwd=ROOT)
        else:
            print(f"Starting the screen at {UI_URL}  (Press Ctrl + C to stop everything)")
            ui = subprocess.Popen(
                [
                    sys.executable, "-m", "streamlit", "run", "ui.py",
                    "--server.headless", "true",
                    "--server.port", "8501",
                    "--browser.gatherUsageStats", "false",
                ],
                cwd=ROOT,
            )
            time.sleep(4)
            webbrowser.open(UI_URL)
            ui.wait()
    except KeyboardInterrupt:
        pass
    finally:
        print("\nStopping everything...")
        stop(ui)
        stop(api)


if __name__ == "__main__":
    main()
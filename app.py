from pathlib import Path
import sys


ROOT_DIR = Path(__file__).resolve().parent
SRC_DIR = ROOT_DIR / "src"

if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from linux_log_analyzer.web import create_app


app = create_app()


if __name__ == "__main__":
    print("Linux Log Analyzer dashboard running at http://127.0.0.1:5000")
    app.run(debug=False, port=5000)

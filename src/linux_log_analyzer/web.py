from __future__ import annotations

from flask import Flask, jsonify, request, send_from_directory
from werkzeug.utils import secure_filename

from . import core


STATE = {
    "results": None,
    "log_path": "logs/samples/auth.log.sample",
    "log_type": "auto",
    "keywords": [],
    "monitor": None,
    "monitoring": False,
}


def refresh_analysis() -> None:
    STATE["results"] = core.run_analysis(
        STATE["log_path"],
        log_type=STATE["log_type"],
        keywords=STATE["keywords"],
    )


def create_app() -> Flask:
    app = Flask(__name__, static_folder="static")
    refresh_analysis()

    @app.get("/")
    def index():
        return send_from_directory(app.static_folder, "index.html")

    @app.get("/api/results")
    def results():
        if STATE["results"] is None:
            refresh_analysis()
        return jsonify(STATE["results"])

    @app.post("/api/analyze")
    def analyze():
        payload = request.get_json(silent=True) or {}
        keywords = payload.get("keywords")
        if isinstance(keywords, str):
            STATE["keywords"] = [item.strip() for item in keywords.split(",") if item.strip()]
        elif isinstance(keywords, list):
            STATE["keywords"] = keywords

        if payload.get("log_type") in {"auto", "auth", "syslog"}:
            STATE["log_type"] = payload["log_type"]
        if payload.get("log_path"):
            STATE["log_path"] = payload["log_path"]

        try:
            refresh_analysis()
        except Exception as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400
        return jsonify({"ok": True, "data": STATE["results"]})

    @app.post("/api/upload")
    def upload():
        if "file" not in request.files:
            return jsonify({"ok": False, "error": "No file provided."}), 400

        uploaded_file = request.files["file"]
        if not uploaded_file.filename:
            return jsonify({"ok": False, "error": "Choose a log file first."}), 400

        file_name = secure_filename(uploaded_file.filename)
        save_path = core.LOG_DIR / file_name
        uploaded_file.save(save_path)
        STATE["log_path"] = str(save_path)
        refresh_analysis()
        return jsonify({"ok": True, "data": STATE["results"]})

    @app.get("/api/export/text")
    def export_text():
        if not STATE["results"]:
            refresh_analysis()
        file_path = core.save_report(STATE["results"], core.OUTPUT_DIR / "dashboard-report.txt", report_format="text")
        return jsonify({"ok": True, "file": str(file_path)})

    @app.get("/api/export/json")
    def export_json():
        if not STATE["results"]:
            refresh_analysis()
        file_path = core.save_report(STATE["results"], core.OUTPUT_DIR / "dashboard-report.json", report_format="json")
        return jsonify({"ok": True, "file": str(file_path)})

    @app.get("/api/export/csv")
    def export_csv():
        if not STATE["results"]:
            refresh_analysis()
        file_path = core.save_csv(STATE["results"]["threats"])
        if not file_path:
            return jsonify({"ok": False, "error": "No threats to export."}), 400
        return jsonify({"ok": True, "file": file_path})

    @app.post("/api/monitor/start")
    def start_monitor():
        if STATE["monitoring"]:
            return jsonify({"ok": False, "error": "Monitor already running."}), 400

        def on_new_data(_new_data: str) -> None:
            refresh_analysis()

        STATE["monitor"] = core.start_monitor(STATE["log_path"], on_new_data, interval=1.5)
        STATE["monitoring"] = True
        return jsonify({"ok": True, "message": "Monitoring started."})

    @app.post("/api/monitor/stop")
    def stop_monitor():
        if STATE["monitor"]:
            STATE["monitor"].stop()
            STATE["monitor"] = None
        STATE["monitoring"] = False
        return jsonify({"ok": True, "message": "Monitoring stopped."})

    @app.get("/api/monitor/status")
    def monitor_status():
        return jsonify({"monitoring": STATE["monitoring"], "log_path": STATE["log_path"]})

    @app.post("/api/threats/<threat_id>/resolve")
    def resolve_threat(threat_id: str):
        if STATE["results"]:
            for threat in STATE["results"]["threats"]:
                if threat["id"] == threat_id:
                    threat["status"] = "RESOLVED"
                    return jsonify({"ok": True})
        return jsonify({"ok": False, "error": "Threat not found."}), 404

    return app

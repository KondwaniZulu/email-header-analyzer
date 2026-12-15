"""
Flask web front end for MailTrace, the email header analyzer.
Run:  python app.py   then open http://127.0.0.1:5000
"""
import json
import os
from pathlib import Path

from flask import Flask, render_template, request, Response

from analyzer import analyze

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024  # 5 MB upload limit

SAMPLES = Path(__file__).parent / "samples"


@app.route("/", methods=["GET", "POST"])
def index():
    raw, report, error = "", None, None
    if request.method == "POST":
        upload = request.files.get("eml")
        if upload and upload.filename:
            raw = upload.read().decode("utf-8", errors="replace")
        else:
            raw = request.form.get("headers", "")
        if raw.strip():
            report = analyze(raw)
        else:
            error = "Paste some headers or choose an .eml file first."
    samples = sorted(p.name for p in SAMPLES.glob("*.eml"))
    return render_template("index.html", raw=raw, report=report, error=error, samples=samples)


@app.route("/sample/<name>")
def sample(name):
    path = SAMPLES / name
    if path.parent != SAMPLES or not path.is_file():
        return "Not found", 404
    raw = path.read_text(encoding="utf-8")
    samples = sorted(p.name for p in SAMPLES.glob("*.eml"))
    return render_template("index.html", raw=raw, report=analyze(raw), error=None, samples=samples)


@app.route("/api/analyze", methods=["POST"])
def api_analyze():
    """JSON API: POST raw header text as the body, get the report back."""
    raw = request.get_data(as_text=True)
    return Response(json.dumps(analyze(raw).to_dict(), indent=2, default=str),
                    mimetype="application/json")


if __name__ == "__main__":
    # Debug mode is off unless you ask for it: FLASK_DEBUG=1 python app.py
    # Never run with debug on a machine other people can reach.
    app.run(debug=os.environ.get("FLASK_DEBUG") == "1")

import argparse
import secrets
import os
import socket
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from flask import Flask, abort, make_response, redirect, render_template, request

from armor import __version__
from armor.collector import DEMO, collect, elevated
from armor.supplement import parse, merge
from armor.rules import assess, ORDER


def create_app(demo=False):
    if elevated():
        raise RuntimeError("Start ARMOR from a standard terminal. Only the standalone collector needs elevation.")
    app = Flask("armor")
    app.config.update(TRUSTED_HOSTS=["127.0.0.1", "localhost"], MAX_CONTENT_LENGTH=2048)
    token = secrets.token_hex(32)
    assets = Path(__file__).parent / "armor/static"
    snapshot = None

    @app.after_request
    def protect(response):
        response.headers["Cache-Control"] = "no-store"
        response.headers["Content-Security-Policy"] = (
            "default-src 'none'; style-src 'unsafe-inline'; script-src 'self'; "
            "frame-ancestors 'none'; form-action 'self'; base-uri 'none'")
        return response

    @app.post("/scan")
    def scan():
        nonlocal snapshot
        if request.form.get("token") != token:
            abort(403)
        host = "LAB-01" if demo else os.environ.get("COMPUTERNAME", socket.gethostname())
        raw = request.form.get("supplement", "").strip()
        if raw and demo:
            abort(400)
        try:
            extra = parse(raw, host) if raw else None
        except (ValueError, RecursionError):
            return page(error="Import rejected. Paste the complete JSON from this PC within five minutes. No new scan ran."), 400
        snapshot = None
        used = []
        try:
            facts = DEMO if demo else collect()
            if extra:
                facts, used = merge(facts, extra)
            rows = assess(facts)
        except RuntimeError as exc:
            return page(error=str(exc)), 503
        counts = Counter(row.status for row in rows)
        covered = len(rows) - counts["Unknown"]
        snapshot = dict(rows=rows, counts=counts, covered=covered,
                        coverage=round(100 * covered / len(rows), 1),
                        imported=", ".join(used) or "No additional readings",
                        source_time=datetime.fromtimestamp(extra["timestamp"], timezone.utc).strftime("%H:%M:%S UTC") if extra else None,
                        time=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
                        host=host)
        return redirect("/", code=303)

    def page(report=False, error=None):
        return render_template("index.html", data=snapshot, demo=demo, report=report,
                               token=token, error=error, version=__version__, order=ORDER,
                               css=(assets / "style.css").read_text(encoding="utf8"),
                               shield=(assets / "shield.svg").read_text(encoding="utf8"))

    @app.get("/")
    def index():
        return page()

    @app.get("/report")
    def report():
        if snapshot is None:
            abort(404)
        response = make_response(page(report=True))
        response.headers["Content-Disposition"] = 'attachment; filename="ARMOR-assessment.html"'
        return response

    return app


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--demo", action="store_true", help="Use synthetic evidence only")
    create_app(parser.parse_args().demo).run(host="127.0.0.1", port=5077, threaded=False, debug=False)

#!/usr/bin/env python3
"""
demo_payment_app -- Flask + SQLite checkout gateway.

*** LAB SIMULATION ONLY ***  Fake/test card numbers, isolated network. This is the
target the attacker intercepts in Phase 2. It serves PLAIN HTTP by default so the
ARP-spoof MITM capture shows the cleartext transaction on the wire; Phase 3 recovery
re-runs it over HTTPS (--tls) to defeat the interception.

Endpoints:
    GET  /               checkout form
    POST /checkout       process a payment -> receipt (HTML, or JSON if asked)
    GET  /health         liveness probe (used by test_harness)
    GET  /transactions   recent transactions as JSON (admin/evidence)

Run:
    python app.py                 # http://0.0.0.0:5000
    python app.py --tls           # https://0.0.0.0:5443 (needs certs/, see --tls help)
    python app.py --init          # create the DB and exit
"""
from __future__ import annotations

import argparse
import uuid
from datetime import datetime, timezone
from pathlib import Path

from flask import Flask, request, jsonify, render_template

from db import init_db, insert_txn, recent_txns, DEFAULT_DB
from payments import luhn_valid, card_brand, mask_pan, digits_only, DECLINE_TEST_CARDS

HERE = Path(__file__).resolve().parent
CERT_DIR = HERE / "certs"


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _wants_json(req) -> bool:
    """True if the caller asked for JSON (JSON body, ?format=json, or Accept)."""
    if req.is_json:
        return True
    if (req.args.get("format") or req.form.get("format")) == "json":
        return True
    accept = req.headers.get("Accept", "")
    return "application/json" in accept and "text/html" not in accept


def create_app(db_path=DEFAULT_DB) -> Flask:
    app = Flask(__name__)
    app.config["DB_PATH"] = str(db_path)
    init_db(db_path)

    @app.get("/")
    def index():
        return render_template("index.html")

    @app.get("/health")
    def health():
        return jsonify(status="ok", service="demo-payment-gateway", time=_now_iso())

    @app.post("/checkout")
    def checkout():
        data = request.get_json(silent=True) or request.form
        cardholder = (data.get("cardholder") or "").strip()
        pan = digits_only(data.get("card_number") or "")
        amount_raw = (data.get("amount") or "").strip()
        currency = ((data.get("currency") or "USD").strip().upper() or "USD")[:3]

        errors: list[str] = []
        if not cardholder:
            errors.append("cardholder required")
        if not pan:
            errors.append("card_number required")
        try:
            amount_cents = round(float(amount_raw) * 100)
            if amount_cents <= 0:
                errors.append("amount must be > 0")
        except ValueError:
            amount_cents = 0
            errors.append("amount invalid")

        approved = (not errors) and luhn_valid(pan) and pan not in DECLINE_TEST_CARDS
        if not approved and not errors and pan:
            errors.append("card declined by issuer")
        status = "APPROVED" if approved else "DECLINED"

        txn = {
            "txn_id": "TXN-" + uuid.uuid4().hex[:12].upper(),
            "created_at": _now_iso(),
            "cardholder": cardholder or "(missing)",
            "card_brand": card_brand(pan) if pan else "Unknown",
            "card_last4": mask_pan(pan),
            "amount_cents": amount_cents,
            "currency": currency,
            "status": status,
            "client_ip": request.remote_addr,
        }
        # Persist masked data only -- never the full PAN or the CVV.
        insert_txn(app.config["DB_PATH"], txn)

        receipt = {
            "txn_id": txn["txn_id"],
            "status": status,
            "cardholder": txn["cardholder"],
            "card_brand": txn["card_brand"],
            "card_last4": txn["card_last4"],
            "amount": f"{amount_cents / 100:.2f}",
            "currency": currency,
            "created_at": txn["created_at"],
            "errors": errors,
        }
        code = 200 if approved else 402
        if _wants_json(request):
            return jsonify(receipt), code
        return render_template("receipt.html", r=receipt), code

    @app.get("/transactions")
    def transactions():
        rows = recent_txns(app.config["DB_PATH"])
        return jsonify(count=len(rows), transactions=rows)

    return app


def _ssl_context(use_tls: bool):
    if not use_tls:
        return None
    cert, key = CERT_DIR / "cert.pem", CERT_DIR / "key.pem"
    if not (cert.exists() and key.exists()):
        raise SystemExit(
            "TLS requested but certs are missing. Generate a self-signed cert:\n\n"
            f'  mkdir -p "{CERT_DIR}"\n'
            f'  openssl req -x509 -newkey rsa:2048 -nodes -days 365 \\\n'
            f'    -keyout "{key}" -out "{cert}" \\\n'
            '    -subj "/CN=gateway.lab.local" \\\n'
            '    -addext "subjectAltName=IP:192.168.20.10,DNS:gateway.lab.local"\n'
        )
    return (str(cert), str(key))


def main() -> None:
    ap = argparse.ArgumentParser(description="demo payment gateway (lab simulation).")
    ap.add_argument("--host", default="0.0.0.0", help="bind address (default 0.0.0.0)")
    ap.add_argument("--port", type=int, help="default 5000 (http) / 5443 (https)")
    ap.add_argument("--db", type=Path, default=DEFAULT_DB)
    ap.add_argument("--tls", action="store_true",
                    help="serve HTTPS using certs/cert.pem + certs/key.pem")
    ap.add_argument("--init", action="store_true", help="initialize the DB and exit")
    args = ap.parse_args()

    if args.init:
        init_db(args.db)
        print(f"Initialized {args.db}")
        return

    app = create_app(args.db)
    ssl_ctx = _ssl_context(args.tls)
    port = args.port or (5443 if args.tls else 5000)
    scheme = "https" if args.tls else "http"
    print("*** LAB SIMULATION -- fake card data only, isolated network ***")
    print(f"demo payment gateway listening on {scheme}://{args.host}:{port}")
    app.run(host=args.host, port=port, ssl_context=ssl_ctx)


if __name__ == "__main__":
    main()

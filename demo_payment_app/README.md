# demo_payment_app

Flask + SQLite checkout gateway — the **target** the attacker intercepts in Phase 2.

> **Lab simulation only.** Fake/test card numbers, isolated network, no real
> cardholder data. The app stores only the masked PAN (last 4) and never the CVV.

## Run

```bash
# from inside demo_payment_app/ (venv active)
python app.py                 # http://0.0.0.0:5000   (Phase 1 baseline + Phase 2 attack)
python app.py --tls           # https://0.0.0.0:5443  (Phase 3 recovery)
python app.py --init          # create payments.db and exit
```

On the gateway VM it listens on `0.0.0.0` so the client VLAN can reach it at
`http://192.168.20.10:5000`.

## Endpoints

| Method | Path | Purpose |
|---|---|---|
| GET  | `/` | Checkout form |
| POST | `/checkout` | Process payment → receipt (HTML, or JSON with `?format=json` / `Accept: application/json`) |
| GET  | `/health` | Liveness probe (used by `test_harness.py`) |
| GET  | `/transactions` | Recent transactions as JSON (evidence/admin) |

## Why plain HTTP by default

Phase 2 demonstrates a MITM reading the transaction. Over HTTP the POST body
(card number, CVV, amount) travels in cleartext and is visible in Wireshark —
that is the vulnerability. **Phase 3** re-runs the same transaction over TLS
(`--tls`) with certificate validation on the client, which defeats the MITM.

## TLS cert for Phase 3

```bash
mkdir -p certs
openssl req -x509 -newkey rsa:2048 -nodes -days 365 \
  -keyout certs/key.pem -out certs/cert.pem \
  -subj "/CN=gateway.lab.local" \
  -addext "subjectAltName=IP:192.168.20.10,DNS:gateway.lab.local"
```

`certs/key.pem` is git-ignored. Test cards: Visa `4111 1111 1111 1111` (approve),
Mastercard `5555 5555 5555 4444` (approve), `4000 0000 0000 0002` (force decline).

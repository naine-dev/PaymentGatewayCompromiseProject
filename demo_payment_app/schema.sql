-- demo_payment_app transaction ledger (LAB SIMULATION ONLY).
-- Stores masked card data only: last 4 digits, never the full PAN or CVV.
CREATE TABLE IF NOT EXISTS transactions (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    txn_id        TEXT    NOT NULL UNIQUE,
    created_at    TEXT    NOT NULL,          -- ISO-8601 UTC
    cardholder    TEXT    NOT NULL,
    card_brand    TEXT    NOT NULL,          -- Visa | Mastercard | Amex | Discover | Unknown
    card_last4    TEXT    NOT NULL,          -- masked PAN (last 4 digits)
    amount_cents  INTEGER NOT NULL,          -- integer cents, avoids float rounding
    currency      TEXT    NOT NULL,
    status        TEXT    NOT NULL,          -- APPROVED | DECLINED
    client_ip     TEXT
);

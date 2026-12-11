# Test Log -- Payment Gateway Compromise & Recovery

Generated: 2026-12-11T18:48:06Z &middot; Phase(s): `baseline` &middot; **6/6 checks passed**

| # | Phase | Check | Result | Detail |
|---|---|---|---|---|
| 1 | baseline | gateway reachable (ping) | PASS | reply from 127.0.0.1 |
| 2 | baseline | payment host reachable (ping) | PASS | reply from 127.0.0.1 |
| 3 | baseline | inter-VLAN path (traceroute) | PASS | 1 hop(s), target reached |
| 4 | baseline | app healthy (GET /health) | PASS | GET /health -> 200 ok |
| 5 | baseline | clean transaction (POST /checkout) | PASS | POST /checkout -> 200 APPROVED TXN-0B2869E8C9A6 |
| 6 | baseline | ARP cache clean | PASS | 1 ARP entries, 0 anomaly(ies) |

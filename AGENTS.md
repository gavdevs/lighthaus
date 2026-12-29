# Lighthaus — agent notes

- Read `docs/plan.md` before changing code. It is the agreed architecture and contract.
- Runtime is Python 3.12 standard library only (no pip dependencies): `ThreadingHTTPServer`,
  `sqlite3`, `urllib`/`http.client`, `hmac`, `hashlib`. Keep the container dependency-free.
- Gates: `python3 -m unittest discover -s tests -v` and `python3 -m compileall lighthaus tools`.
- The LP3 app (`~/Projects/light/lightious`) is the frozen contract. Never change its request
  paths, JSON field names, error statuses, or media URL shape to suit Lighthaus.
- TubeHaus is an upstream, not a codebase to fork. Call only its `/api/v1` and media URLs through
  one client module. Never expose a TubeHaus URL or cookie to a device.
- No secrets or bearer tokens in logs, test output, fixtures, or commits. Test keys are synthetic.
- No real deployment from a card: Isengard changes and LP3 cutover are owner-gated in `docs/plan.md`.

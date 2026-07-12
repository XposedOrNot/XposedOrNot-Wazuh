# Changelog

## 1.0.0 — 2026-07-12

- Initial release for Wazuh 4.x: enrich alerts containing email addresses with XposedOrNot breach exposure.
- Keyless by default (free community API); optional `<api_key>` uses the Plus API.
- sqlite cache (TTL) + per-email suppression window keep keyless usage viable (~600 unique emails/day).
- Pipeline-safe: 5s timeout, 429 cooldown-and-skip (never blocks integratord), capped 6KB socket payload.
- Emails masked in logs and alerts; `xon_schema` versioned payload; rules at levels 7/10/10.
- Stdlib + requests only (runs under the manager's embedded Python); `--test` dry-run mode; unit tests.

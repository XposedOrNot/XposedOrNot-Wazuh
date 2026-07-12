# Wazuh integration — distribution & verification (internal)

## Distribution (no upstream PR — 5.x removed the mechanism)

1. **This repo** is the channel: Wazuh admins install `custom-*` scripts manually. Live on publish.
2. **wazuh.com blog pitch** — "Detecting breached credentials at login with Wazuh + XposedOrNot" (docker recipe + dashboard screenshots). Primary DA-backlink.
3. Community: Wazuh Slack/Discord, Google Group, r/Wazuh.
4. Wazuh 5.x watch: build a v2 when the engine-native integration mechanism stabilizes.

## Verification evidence (2026-07-12)

- 11/11 unit tests: email extraction (known fields + regex fallback + office365 URL-encoding), free/Plus API, clean 404, cache hit/TTL/suppression-window-expiry, 429 cooldown-and-skip, 6KB payload cap + truncated marker, socket framing (agent + manager forms), masking.
- Live `--test` dry run: sshd auth alert → test@example.com → 202 breaches, masked email, worst risk, 3347-byte payload, schema 1.
- Interpreter/deps: stdlib + `requests` only; shebang `/var/ossec/framework/python/bin/python3`.
- Capacity: 7-day TTL + 25/hour keyless ≈ 600 unique emails/day (documented in README).
- Pending: full E2E on a docker single-node manager (recipe in docker/) + dashboard screenshots for README/blog — Deva's environment.

## Argv contract (matched to 4.14.x virustotal.py)
alert_file=args[1], api_key=args[2], debug=args[4]=='debug', timeout=args[6]. Socket `1:xposedornot:<json>` (manager) / `1:<location>->xposedornot:<json>` (agent).

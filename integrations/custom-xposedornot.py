#!/var/ossec/framework/python/bin/python3
# XposedOrNot integration for Wazuh 4.x
# Copyright (C) 2026, XposedOrNot. MIT License.
#
# Checks email addresses seen in alerts (authentication, user creation, IdP
# logs) against the XposedOrNot data-breach database and raises an enriched
# alert when the address is exposed.
#
# Works without any API key via the free community API (2 req/s, 25/hour per
# IP); an optional key (console.xposedornot.com) switches to the Plus API.
# A local cache plus a per-email suppression window keep keyless usage viable.
#
# ossec.conf configuration:
# <integration>
#   <name>custom-xposedornot</name>
#   <group>authentication_success,adduser</group>
#   <api_key>OPTIONAL_XON_KEY</api_key>  <!-- omit for the free keyless API -->
#   <alert_format>json</alert_format>
# </integration>
#
# Tuning (environment, all optional):
#   XON_CACHE_PATH       default /var/ossec/var/xon-cache.db
#   XON_CACHE_TTL_DAYS   default 7
#   XON_SUPPRESS_HOURS   default 24 (one enriched alert per email per window)
#   XON_MAX_EMAILS       default 3  (max candidates checked per alert)
#
# Dry run (no socket, no cache writes):
#   custom-xposedornot.py --test /path/to/alert.json [api_key]

import hashlib
import json
import os
import re
import sqlite3
import sys
import time
from socket import AF_UNIX, SOCK_DGRAM, socket
from urllib.parse import quote

# Exit error codes (mirroring the stock integrations)
ERR_NO_REQUEST_MODULE = 1
ERR_BAD_ARGUMENTS = 2
ERR_SOCKET_OPERATION = 5
ERR_FILE_NOT_FOUND = 6
ERR_INVALID_JSON = 7

try:
    import requests
except Exception:
    print("No module 'requests' found. Install: pip install requests")
    sys.exit(ERR_NO_REQUEST_MODULE)

# Global vars
debug_enabled = False
test_mode = False
timeout = 5
pwd = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))

LOG_FILE = f'{pwd}/logs/integrations.log'
SOCKET_ADDR = f'{pwd}/queue/sockets/queue'

ALERT_INDEX = 1
APIKEY_INDEX = 2
TIMEOUT_INDEX = 6

FREE_API = 'https://api.xposedornot.com/v1/breach-analytics'
PLUS_API = 'https://plus-api.xposedornot.com/v3/check-email'
USER_AGENT = 'XposedOrNot-Wazuh/1.0 (+https://github.com/XposedOrNot/XposedOrNot-Wazuh)'

CACHE_PATH = os.environ.get('XON_CACHE_PATH', f'{pwd}/var/xon-cache.db')
CACHE_TTL = int(os.environ.get('XON_CACHE_TTL_DAYS', '7')) * 86400
SUPPRESS_WINDOW = int(os.environ.get('XON_SUPPRESS_HOURS', '24')) * 3600
MAX_EMAILS = int(os.environ.get('XON_MAX_EMAILS', '3'))
MAX_PAYLOAD_BYTES = 6144
XON_SCHEMA = 1

EMAIL_RE = re.compile(r'\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b')

# Well-known alert fields that carry an email, checked before the regex sweep.
EMAIL_FIELD_PATHS = [
    ('data', 'email'),
    ('data', 'user_email'),
    ('data', 'mail'),
    ('data', 'srcuser'),
    ('data', 'dstuser'),
    ('data', 'user'),
    ('data', 'office365', 'UserId'),
    ('data', 'gcp', 'protoPayload', 'authenticationInfo', 'principalEmail'),
    ('data', 'okta', 'actor', 'alternateId'),
    ('data', 'aws', 'userIdentity', 'userName'),
]

RISK_ORDER = {'plaintextpassword': 3, 'easytocrack': 2, 'unknown': 1, 'hardtocrack': 0}


def main(args):
    global debug_enabled
    global timeout
    try:
        bad_arguments = False
        msg = ''
        if len(args) >= 4:
            debug_enabled = len(args) > 4 and args[4] == 'debug'
            if len(args) > TIMEOUT_INDEX:
                timeout = int(args[TIMEOUT_INDEX])
        else:
            msg = '# Error: Wrong arguments\n'
            bad_arguments = True

        with open(LOG_FILE, 'a') as f:
            f.write(msg)

        if bad_arguments:
            debug('# Error: Exiting, bad arguments. Inputted: %s' % args)
            sys.exit(ERR_BAD_ARGUMENTS)

        process_args(args)

    except Exception as e:
        debug(str(e))
        raise


def process_args(args):
    debug('# Running XposedOrNot script')
    alert_file_location = args[ALERT_INDEX]
    apikey = (args[APIKEY_INDEX] or '').strip()

    json_alert = get_json_alert(alert_file_location)
    debug("# Opening alert file at '%s'" % alert_file_location)

    for msg in process_alert(json_alert, apikey):
        send_msg(msg, json_alert.get('agent'))


def process_alert(alert, apikey, cache_path=None):
    """Yield one enriched event per breached (non-suppressed) email in the alert."""
    emails = extract_emails(alert)
    if not emails:
        debug('# No email candidates in the alert')
        return

    cache = Cache(cache_path or CACHE_PATH)
    now = int(time.time())
    for email in emails[:MAX_EMAILS]:
        if cache.suppressed(email, now, SUPPRESS_WINDOW):
            debug('# Suppressed (window active): %s' % mask(email))
            continue

        cached = cache.get(email, now, CACHE_TTL)
        if cached is not None:
            result = cached
            debug('# Cache hit for %s' % mask(email))
        else:
            if cache.in_cooldown(now):
                debug('# Rate-limit cooldown active; skipping %s' % mask(email))
                continue
            result = query_api(email, apikey, cache, now)
            if result is None:
                continue
            cache.put(email, result, now)

        if result.get('breaches'):
            cache.mark_alerted(email, now)
            yield build_event(alert, email, result)


def extract_emails(alert):
    """Collect candidate emails: well-known fields first, then a regex sweep."""
    found = []

    def push(value):
        candidate = str(value or '').strip().lower()
        if EMAIL_RE.fullmatch(candidate) and len(candidate) <= 254 and candidate not in found:
            found.append(candidate)

    for path in EMAIL_FIELD_PATHS:
        node = alert
        for key in path:
            node = node.get(key) if isinstance(node, dict) else None
            if node is None:
                break
        if node is not None:
            push(node)

    if not found:
        blob = json.dumps(alert.get('data', {}))
        for match in EMAIL_RE.findall(blob):
            push(match)
            if len(found) >= MAX_EMAILS:
                break
    return found


def query_api(email, apikey, cache, now):
    """Query XON. Returns normalised dict ({} = clean), or None on failure."""
    headers = {'Accept': 'application/json', 'User-Agent': USER_AGENT}
    if apikey:
        url = '%s/%s' % (PLUS_API, quote(email, safe=''))
        params = {'detailed': 'true'}
        headers['x-api-key'] = apikey
    else:
        url = FREE_API
        params = {'email': email}

    try:
        response = requests.get(url, params=params, headers=headers, timeout=timeout)
    except requests.RequestException as e:
        debug('# Error: XON request failed for %s: %s' % (mask(email), e.__class__.__name__))
        return None

    if response.status_code == 404:
        return {}
    if response.status_code == 429:
        retry_after = response.headers.get('Retry-After')
        cooldown = int(retry_after) if retry_after and retry_after.isdigit() else 120
        cache.set_cooldown(now + max(cooldown, 60))
        debug(
            '# XON rate limit reached (keyless: 2/s, 25/hour); cooling down %ss.'
            ' An optional api_key raises limits.' % max(cooldown, 60)
        )
        return None
    if response.status_code >= 400:
        debug('# Error: XON returned HTTP %s' % response.status_code)
        return None

    try:
        data = response.json()
    except ValueError:
        debug('# Error: XON returned invalid JSON')
        return None
    return normalise_plus(data) if apikey else normalise_free(data)


def normalise_free(data):
    breaches = []
    for entry in (data.get('ExposedBreaches') or {}).get('breaches_details') or []:
        breaches.append(_norm_breach(entry, name_key='breach', date_key='xposed_date'))
    if not breaches:
        return {}
    risk = (data.get('BreachMetrics') or {}).get('risk') or []
    first = risk[0] if risk and isinstance(risk[0], dict) else {}
    return {'breaches': breaches, 'risk_label': first.get('risk_label'), 'risk_score': first.get('risk_score')}


def normalise_plus(data):
    breaches = [_norm_breach(e, name_key='breach_id', date_key='breached_date') for e in data.get('breaches') or []]
    return {'breaches': breaches, 'risk_label': None, 'risk_score': None} if breaches else {}


def _norm_breach(entry, name_key, date_key):
    try:
        records = int(entry.get('xposed_records'))
    except (TypeError, ValueError):
        records = 0
    return {
        'name': entry.get(name_key),
        'year': str(entry.get(date_key) or '')[:4],
        'records': records,
        'password_risk': entry.get('password_risk') or 'unknown',
        'data_classes': [c.strip() for c in str(entry.get('xposed_data') or '').split(';') if c.strip()],
    }


def build_event(alert, email, result):
    """Build the enriched event payload, capped to MAX_PAYLOAD_BYTES."""
    breaches = result['breaches']
    years = sorted(b['year'] for b in breaches if b['year'])
    data_classes = sorted({c for b in breaches for c in b['data_classes']})
    worst = max(breaches, key=lambda b: RISK_ORDER.get(b['password_risk'], 1))

    payload = {
        'integration': 'xposedornot',
        'xon_schema': XON_SCHEMA,
        'xon': {
            'email_masked': mask(email),
            'email_sha256_prefix': hashlib.sha256(email.encode()).hexdigest()[:16],
            'breaches_count': len(breaches),
            'breach_names': [b['name'] for b in breaches if b['name']],
            'truncated': False,
            'first_year': years[0] if years else None,
            'latest_year': years[-1] if years else None,
            'total_records': sum(b['records'] for b in breaches),
            'data_classes': data_classes[:20],
            'password_risk_worst': worst['password_risk'],
            'risk_label': result.get('risk_label'),
            'risk_score': result.get('risk_score'),
            'source_rule_id': (alert.get('rule') or {}).get('id'),
            'source_alert_id': alert.get('id'),
        },
    }
    while len(json.dumps(payload)) > MAX_PAYLOAD_BYTES and payload['xon']['breach_names']:
        payload['xon']['breach_names'] = payload['xon']['breach_names'][:max(1, len(payload['xon']['breach_names']) // 2)]
        payload['xon']['truncated'] = True
    return payload


def mask(email):
    local, _, domain = email.partition('@')
    return (local[:1] + '***@' + domain) if domain else '***'


class Cache:
    """sqlite cache: lookup results (TTL), per-email suppression, 429 cooldown."""

    def __init__(self, path):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        self.conn = sqlite3.connect(path, timeout=5)
        self.conn.execute('PRAGMA busy_timeout = 2000')
        self.conn.execute(
            'CREATE TABLE IF NOT EXISTS lookups ('
            ' email_hash TEXT PRIMARY KEY, payload TEXT, ts INTEGER, alerted_ts INTEGER)'
        )
        self.conn.execute('CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value INTEGER)')
        self.conn.commit()

    @staticmethod
    def _key(email):
        return hashlib.sha256(email.encode()).hexdigest()

    def get(self, email, now, ttl):
        row = self.conn.execute(
            'SELECT payload, ts FROM lookups WHERE email_hash = ?', (self._key(email),)
        ).fetchone()
        if row and now - row[1] <= ttl:
            return json.loads(row[0])
        return None

    def put(self, email, result, now):
        self.conn.execute(
            'INSERT INTO lookups (email_hash, payload, ts, alerted_ts) VALUES (?, ?, ?, 0)'
            ' ON CONFLICT(email_hash) DO UPDATE SET payload = excluded.payload, ts = excluded.ts',
            (self._key(email), json.dumps(result), now),
        )
        self.conn.commit()

    def suppressed(self, email, now, window):
        row = self.conn.execute(
            'SELECT alerted_ts FROM lookups WHERE email_hash = ?', (self._key(email),)
        ).fetchone()
        return bool(row and row[0] and now - row[0] < window)

    def mark_alerted(self, email, now):
        self.conn.execute(
            'UPDATE lookups SET alerted_ts = ? WHERE email_hash = ?', (now, self._key(email))
        )
        self.conn.commit()

    def in_cooldown(self, now):
        row = self.conn.execute("SELECT value FROM meta WHERE key = 'cooldown_until'").fetchone()
        return bool(row and row[0] > now)

    def set_cooldown(self, until):
        self.conn.execute(
            "INSERT INTO meta (key, value) VALUES ('cooldown_until', ?)"
            ' ON CONFLICT(key) DO UPDATE SET value = excluded.value',
            (until,),
        )
        self.conn.commit()


def send_msg(msg, agent=None):
    if not agent or agent.get('id') == '000':
        string = '1:xposedornot:{0}'.format(json.dumps(msg))
    else:
        location = '[{0}] ({1}) {2}'.format(agent['id'], agent['name'], agent.get('ip', 'any'))
        location = location.replace('|', '||').replace(':', '|:')
        string = '1:{0}->xposedornot:{1}'.format(location, json.dumps(msg))

    debug('# Event to analysisd: %s' % string)
    if test_mode:
        print(json.dumps(msg, indent=2))
        return
    try:
        sock = socket(AF_UNIX, SOCK_DGRAM)
        sock.connect(SOCKET_ADDR)
        sock.send(string.encode())
        sock.close()
    except FileNotFoundError:
        debug('# Error: Unable to open socket connection at %s' % SOCKET_ADDR)
        sys.exit(ERR_SOCKET_OPERATION)


def get_json_alert(file_location):
    try:
        with open(file_location) as alert_file:
            return json.load(alert_file)
    except FileNotFoundError:
        debug("# JSON file for alert %s doesn't exist" % file_location)
        sys.exit(ERR_FILE_NOT_FOUND)
    except json.decoder.JSONDecodeError as e:
        debug('Failed getting JSON alert. Error: %s' % e)
        sys.exit(ERR_INVALID_JSON)


def debug(msg):
    if debug_enabled:
        print(msg)
        try:
            with open(LOG_FILE, 'a') as f:
                f.write(msg + '\n')
        except OSError:
            pass


if __name__ == '__main__':
    if len(sys.argv) >= 3 and sys.argv[1] == '--test':
        # Dry run: print the would-be events, touch no socket, use a throwaway cache.
        test_mode = True
        debug_enabled = True
        LOG_FILE = '/dev/null'
        alert = get_json_alert(sys.argv[2])
        key = sys.argv[3] if len(sys.argv) > 3 else ''
        events = list(process_alert(alert, key, cache_path='/tmp/xon-cache-test.db'))
        if not events:
            print('# No enriched event (no email found, clean result, or suppressed).')
        for event in events:
            print(json.dumps(event, indent=2))
        sys.exit(0)
    main(sys.argv)

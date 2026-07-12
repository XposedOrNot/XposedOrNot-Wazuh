# Single-node Wazuh test recipe

End-to-end test of the XposedOrNot integration on a throwaway Wazuh 4.x manager.

```bash
# 1. Bring up a single-node Wazuh (official images)
git clone https://github.com/wazuh/wazuh-docker.git -b v4.14.0 wazuh-docker
cd wazuh-docker/single-node
docker compose up -d

# 2. Install the integration into the manager container
docker cp ../../integrations/custom-xposedornot.py single-node-wazuh.manager-1:/var/ossec/integrations/
docker cp ../../rules/xon_rules.xml single-node-wazuh.manager-1:/var/ossec/etc/rules/
docker exec single-node-wazuh.manager-1 bash -c '
  chown root:wazuh /var/ossec/integrations/custom-xposedornot.py &&
  chmod 750 /var/ossec/integrations/custom-xposedornot.py &&
  chown wazuh:wazuh /var/ossec/etc/rules/xon_rules.xml'

# 3. Add the <integration> block (config/ossec.conf.snippet.xml) to
#    /var/ossec/etc/ossec.conf inside the container, then:
docker exec single-node-wazuh.manager-1 /var/ossec/bin/wazuh-control restart

# 4. Inject a test alert and watch for the enriched alert in the dashboard
#    (or /var/ossec/logs/alerts/alerts.json).
```

Quick offline check without a manager:

```bash
../integrations/custom-xposedornot.py --test ../tests/fixtures/alert_auth_success.json
```

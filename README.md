# open-soc-xdr-lab
wazuh/
custom-rules/]
   ├── ssh-bruteforce.xml
  ├── fim-passwd.xml
   ├── windows-rdp.xml
   └── eicar-malware.xml

── integrations/
  ├── iris-forward.py
  └── shuffle-webhook.py

├── active-response/
  └── block-ip.sh
wazuh/custom-rules/ssh-bruteforce.xml
<group name="ssh, brute_force, authentication">
  <rule id="100001" level="10">
    <decoded_as>json</decoded_as>
    <field name="system.auth.ssh.event" type="string">Failed password</field>
    <description>SSH Brute Force Attempt Detected</description>
    <mitre>
      <id>T1110</id>
    </mitre>
  </rule>
</group>

wazuh/custom-rules/fim-passwd.xml
<group name="fim, integrity, passwd">
  <rule id="100002" level="12">
    <if_sid>550</if_sid>
    <field name="file.path">/etc/passwd</field>
    <description>Critical file modification: /etc/passwd changed</description>
    <mitre>
      <id>T1098</id>
    </mitre>
  </rule>
</group>

wazuh/custom-rules/windows-rdp.xml
<group name="windows, authentication, rdp">
  <rule id="100003" level="10">
    <if_group>windows</if_group>
    <field name="win.eventdata.LogonType">10</field>
    <description>Multiple Failed RDP Login Attempts</description>
    <mitre>
      <id>T1110</id>
    </mitre>
  </rule>
</group>

wazuh/custom-rules/eicar-malware.xml
<group name="malware, eicar, windows">
  <rule id="100004" level="12">
    <if_group>windows</if_group>
    <field name="file.hash.md5">44d88612fea8a8f36de82e1278abb02f</field>
    <description>EICAR Test File Detected</description>
    <mitre>
      <id>T1204</id>
    </mitre>
  </rule>
</group>

wazuh/integrations/iris-forward.py
#!/usr/bin/env python3
import json, sys, requests

IRIS_URL = "https://iris-server/api/alerts"
API_KEY = "PUT_YOUR_IRIS_KEY_HERE"

alert = json.load(sys.stdin)

headers = {"Authorization": f"Bearer {API_KEY}", "Content-Type": "application/json"}
r = requests.post(IRIS_URL, headers=headers, json=alert)

if r.status_code == 201:
    print("Alert forwarded to IRIS successfully")
else:
    print(f"Failed to forward alert: {r.status_code}")

wazuh/integrations/shuffle-webhook.py
#!/usr/bin/env python3
import json, sys, requests

SHUFFLE_WEBHOOK = "https://shuffle-server/api/v1/hooks/your-webhook-id"

alert = json.load(sys.stdin)

r = requests.post(SHUFFLE_WEBHOOK, json=alert)

if r.status_code == 200:
    print("Alert sent to Shuffle workflow")
else:
    print(f"Error sending to Shuffle: {r.status_code}")

wazuh/active-response/block-ip.sh
#!/bin/bash
# Block an IP using iptables (Linux endpoint)

read INPUT_JSON
IP=$(echo $INPUT_JSON | jq -r '.parameters.srcip')

if [[ -n "$IP" ]]; then
  /sbin/iptables -A INPUT -s $IP -j DROP
  echo "$(date) - Blocked malicious IP: $IP" >> /var/log/wazuh-active-response.log
fi
 **custom-rules/** → Detection logic (SSH brute force, FIM changes, RDP, malware)  
- **integrations/** → Python scripts to forward alerts to IRIS & Shuffle  
- **active-response/** → Automated response scripts (e.g., block malicious IPs)  


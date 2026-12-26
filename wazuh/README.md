# Wazuh integration

- `mfa_security_rules.xml`: the lab's twelve custom rules (one base rule and eleven alert rules), as supplied from the running Wazuh 4.14.7 manager.
- `agent_config.xml`: a sanitized example of the Windows agent log collection configuration. Replace the placeholder path with your actual application log location and merge the localfile block into your existing agent configuration. Do not replace the whole configuration.

The lab used an enrolled Windows agent and a Wazuh manager on an Ubuntu VM. Back up existing configuration and check for conflicting rule IDs before installing the custom rules under `/var/ossec/etc/rules/`. The lab validated rules with `sudo /var/ossec/bin/wazuh-analysisd -t` and `sudo /var/ossec/bin/wazuh-logtest` before restarting the manager.

Rule 110109 correlates five matching failed-password alerts in 120 seconds for the same username and maps the detection to MITRE ATT&CK T1110. Rules 110110 and 110111 use regular expressions against the raw JSON status value. The application performs the account lockout; the SIEM monitors and alerts.

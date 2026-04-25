# Kibana Alert Rule — SSH Brute Force Detection

Rule Name:    SSH Brute Force Detection
Rule Type:    Elasticsearch query (threshold)
Data View:    syslog
Query (KQL):  log_message: *wronguser*

Threshold Settings:
  WHEN      count()
  OVER      all documents
  IS ABOVE  5
  FOR THE   LAST 1 minute

Severity:     High

Triage Steps:
  1. Identify source IP from log_message field
  2. Check if IP is internal or external
  3. Review full auth.log for the time window
  4. Block IP at firewall if confirmed:
     sudo ufw deny from <attacker_ip> to any

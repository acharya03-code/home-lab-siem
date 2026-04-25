# Home Lab SIEM — Brute Force Detection with ELK Stack

> A beginner cybersecurity project building a fully functional Security Information and Event Management (SIEM) system on Ubuntu using the ELK stack to detect SSH brute force attacks in real time.

---

## Table of Contents

- [Project Overview](#project-overview)
- [Environment](#environment)
- [Architecture](#architecture)
- [Setup Guide](#setup-guide)
- [Log Ingestion Configuration](#log-ingestion-configuration)
- [Attack Simulation](#attack-simulation)
- [Detection Results](#detection-results)
- [Alert Rule](#alert-rule)
- [What I Learned](#what-i-learned)
- [Future Improvements](#future-improvements)

---

## Project Overview

| Field | Detail |
|---|---|
| **Goal** | Detect SSH brute force attacks using a self-hosted SIEM |
| **Tools** | Elasticsearch, Logstash, Kibana (ELK Stack 8.19) |
| **OS** | Ubuntu 24.04 (inside VirtualBox VM) |
| **Log Sources** | `/var/log/syslog`, `/var/log/auth.log` |
| **Attack Simulated** | SSH brute force (repeated failed login attempts) |
| **Detection** | Real-time log parsing + Kibana alert rule |

---

## Environment

- **Host Machine:** Personal computer (Windows/macOS/Linux)
- **Virtualization:** VirtualBox
- **Guest VM:** Ubuntu 24.04 LTS
- **Network Mode:** NAT (isolated from host network)
- **RAM allocated to VM:** 4GB minimum (ELK is memory-heavy)

> All tools installed inside the VM only. Host machine is completely unaffected.

---

## Architecture

```
┌─────────────────────────────────────────────┐
│              Ubuntu VM                       │
│                                             │
│  Log Sources          ELK Stack             │
│  ┌─────────────┐     ┌──────────────────┐   │
│  │ /var/log/   │────▶│    Logstash      │   │
│  │  syslog     │     │  (parse & ship)  │   │
│  └─────────────┘     └────────┬─────────┘   │
│  ┌─────────────┐              │             │
│  │ /var/log/   │              ▼             │
│  │  auth.log   │     ┌──────────────────┐   │
│  └─────────────┘     │  Elasticsearch   │   │
│                      │  (store & index) │   │
│  Attack Tools        └────────┬─────────┘   │
│  ┌─────────────┐              │             │
│  │    nmap     │              ▼             │
│  │    ssh      │     ┌──────────────────┐   │
│  └─────────────┘     │     Kibana       │   │
│                      │ (visualize+alert)│   │
│                      └──────────────────┘   │
└─────────────────────────────────────────────┘
```

---

## Setup Guide

### Step 1 — Add Elastic Repository

```bash
wget -qO - https://artifacts.elastic.co/GPG-KEY-elasticsearch | sudo apt-key add -

echo "deb https://artifacts.elastic.co/packages/8.x/apt stable main" | \
sudo tee /etc/apt/sources.list.d/elastic-8.x.list

sudo apt update
```

**What this does:**
- Downloads Elastic's GPG signing key and marks it trusted
- Adds Elastic's package repository to Ubuntu's software sources
- Refreshes the package list

---

### Step 2 — Install ELK Stack

```bash
sudo apt install elasticsearch logstash kibana -y
```

**Components installed:**
- **Elasticsearch** — the database that stores and indexes logs
- **Logstash** — the pipeline that collects, parses, and ships logs
- **Kibana** — the web UI for searching, visualizing, and alerting

> Note the auto-generated Elasticsearch superuser password shown during install. Save it immediately.

---

### Step 3 — Start Services

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now elasticsearch
sudo systemctl enable --now kibana
sudo systemctl enable --now logstash
```

**Verify all three are running:**

```bash
sudo systemctl status elasticsearch --no-pager
sudo systemctl status kibana --no-pager
sudo systemctl status logstash --no-pager
```

Expected output for each: `Active: active (running)`

---

### Step 4 — Configure Kibana

Open browser inside the VM and navigate to:

```
http://localhost:5601
```

**Setup steps:**

1. Generate enrollment token:
```bash
sudo /usr/share/elasticsearch/bin/elasticsearch-create-enrollment-token -s kibana
```

2. Paste the token in the Kibana browser setup page

3. Get verification code:
```bash
sudo /usr/share/kibana/bin/kibana-verification-code
```

4. Enter the 6-digit code in the browser

5. Log in with:
   - Username: `elastic`
   - Password: *(the password saved during install, or reset with command below)*

```bash
# Reset password if needed
sudo /usr/share/elasticsearch/bin/elasticsearch-reset-password -u elastic -i
```

---

### Step 5 — Configure Encryption Keys (required for Alerting)

```bash
sudo /usr/share/kibana/bin/kibana-encryption-keys generate
```

Add the output to Kibana config:

```bash
sudo nano /etc/kibana/kibana.yml
```

Paste at the bottom:

```yaml
xpack.encryptedSavedObjects.encryptionKey: "YOUR_GENERATED_KEY"
xpack.reporting.encryptionKey: "YOUR_GENERATED_KEY"
xpack.security.encryptionKey: "YOUR_GENERATED_KEY"
```

Restart Kibana:

```bash
sudo systemctl restart kibana
```

---

## Log Ingestion Configuration

### Fix Permissions

Give Logstash read access to system log files:

```bash
sudo usermod -aG adm logstash
```

### Logstash Pipeline Config

Create the pipeline configuration file:

```bash
sudo nano /etc/logstash/conf.d/syslog.conf
```

Paste this configuration:

```ruby
input {
  file {
    path => ["/var/log/syslog", "/var/log/auth.log"]
    start_position => "beginning"
    type => "syslog"
  }
}

filter {
  grok {
    match => {
      "message" => "%{TIMESTAMP_ISO8601:timestamp} %{HOSTNAME:host_name} %{PROG:program}(?:\[%{POSINT:pid}\])?: %{GREEDYDATA:log_message}"
    }
  }
}

output {
  elasticsearch {
    hosts => ["https://localhost:9200"]
    user => "elastic"
    password => "YOUR_ELASTIC_PASSWORD"
    ssl_certificate_verification => false
    index => "syslog-%{+YYYY.MM.dd}"
  }
}
```

**Config explained:**

| Section | Purpose |
|---|---|
| `input` | Reads both syslog and auth.log from the beginning |
| `filter/grok` | Parses each log line into structured fields (timestamp, program, message) |
| `output` | Ships parsed events to Elasticsearch, one index per day |

Restart Logstash to apply:

```bash
sudo systemctl restart logstash
```

### Create Kibana Data View

Navigate to:
```
http://localhost:5601/app/management/kibana/dataViews
```

Create a data view with:
- **Name:** `syslog`
- **Index pattern:** `syslog-*`
- **Timestamp field:** `@timestamp`

---

## Attack Simulation

### Install SSH Server

```bash
sudo apt install openssh-server -y
sudo systemctl enable --now ssh
```

### Simulate SSH Brute Force

```bash
for i in {1..10}; do ssh wronguser@localhost 2>/dev/null; done
```

This simulates an attacker attempting repeated SSH logins with an invalid username — a classic brute force pattern.

**What gets logged in `/var/log/auth.log`:**

```
2026-04-11T21:39:50 rj-VirtualBox sshd[31546]: Failed password for invalid user wronguser from 127.0.0.1 port 37456 ssh2
2026-04-11T21:39:50 rj-VirtualBox sshd[31546]: Invalid user wronguser from 127.0.0.1 port 37456
2026-04-11T21:39:50 rj-VirtualBox sshd[31546]: Connection closed by invalid user wronguser 127.0.0.1 port 37456 [preauth]
```

---

## Detection Results

After the simulation, search in Kibana Discover:

```
log_message: *wronguser*
```

**Results show:**

| Field | Value |
|---|---|
| Source IP | `127.0.0.1` |
| Target user | `wronguser` (invalid) |
| Event types | `Failed password`, `Invalid user`, `Connection closed` |
| Log source | `/var/log/auth.log` |
| Total events | 30+ entries from 10 connection attempts |

Each SSH connection attempt generates multiple log entries — failed auth, invalid user notice, and connection closure — giving full visibility into the attack pattern.

---

## Alert Rule

Created a detection rule in Kibana:

| Setting | Value |
|---|---|
| **Data view** | syslog |
| **Query** | `log_message: *wronguser*` |
| **Condition** | Count > 5 |
| **Time window** | Last 1 minute |
| **Severity** | High |

This rule fires when more than 5 failed attempts from an invalid user occur within 1 minute — a reliable signal for brute force activity.

---

## What I Learned

- How the ELK stack works as a SIEM pipeline: collect → parse → store → visualize
- How Logstash grok patterns parse unstructured log lines into structured fields
- Why log permissions matter (the `adm` group fix for Logstash)
- How SSH brute force attempts appear in `auth.log`
- How to write KQL (Kibana Query Language) to search for specific events
- How threshold-based alerting works in a SOC context
- The difference between raw logs and parsed, indexed, searchable security events

---

## Future Improvements

- [ ] Add nmap port scan detection rule
- [ ] Ingest UFW/iptables firewall logs
- [ ] Build a Kibana dashboard with attack visualizations
- [ ] Set up a Cowrie SSH honeypot as an additional log source
- [ ] Add GeoIP enrichment to map attacker IP locations
- [ ] Write a formal incident response report for a detected event

---

## Skills Demonstrated

`ELK Stack` `Log Analysis` `SIEM` `Logstash` `Elasticsearch` `Kibana` `Linux` `SSH` `Blue Team` `Threat Detection` `KQL` `Grok Parsing` `Incident Detection`

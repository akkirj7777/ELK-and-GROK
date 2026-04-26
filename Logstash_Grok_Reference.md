# Logstash Grok Parsing — Complete Reference Guide
> CEF Log Format • Pattern Reference • Field Definitions

---

## Table of Contents
1. [What is Grok?](#1-what-is-grok)
2. [Common Built-in Patterns](#2-common-built-in-patterns)
3. [CEF Log Format](#3-cef-log-format)
4. [CEF Extension Fields Explained](#4-cef-extension-fields-explained)
5. [Grok Pattern for This Log](#5-grok-pattern-for-this-log)
6. [CEF Extension Fields — Quick Reference](#6-cef-extension-fields--quick-reference)
7. [Debugging Tips](#7-debugging-tips)

---

## 1. What is Grok?

**Grok** is a pattern-matching tool in Logstash that transforms unstructured log data into structured, queryable fields. It uses named regular expressions to extract key values from raw log lines.

The core syntax is:
```
%{PATTERN_NAME:field_name}
```

- **`PATTERN_NAME`** — a built-in or custom named regex
- **`field_name`** — the output field where the matched value is stored

---

## 2. Common Built-in Patterns

| Pattern | Matches | Example |
|---|---|---|
| `%{IP}` | IPv4 / IPv6 address | `192.168.1.1` |
| `%{NUMBER}` | Integer or float | `404`, `3.14` |
| `%{WORD}` | Single word (no spaces) | `GET`, `ERROR` |
| `%{DATA}` | Any string (lazy — stops early) | `anything here` |
| `%{GREEDYDATA}` | Any string (greedy — to end of line) | `rest of the line...` |
| `%{TIMESTAMP_ISO8601}` | ISO 8601 timestamp | `2024-01-15T10:30:00Z` |
| `%{HTTPDATE}` | Apache/HTTP date format | `15/Jan/2024:10:30:00 +0000` |
| `%{LOGLEVEL}` | Standard log levels | `INFO`, `ERROR`, `WARN`, `DEBUG` |
| `%{URI}` | Full URI/URL | `https://example.com/path` |
| `%{HOSTNAME}` | Hostname or FQDN | `server01`, `host.example.com` |
| `%{NOTSPACE}` | Any string with no whitespace | `pac009765` |
| `%{PATH}` | File system path | `/var/log/app.log` |

---

## 3. CEF Log Format

**CEF (Common Event Format)** is a standardized log format originally defined by ArcSight/Micro Focus for SIEM systems. It is widely used by security devices (firewalls, IDS/IPS, DLP tools) for high-volume log transmission to platforms like Splunk, QRadar, and Elasticsearch.

### 3.1 CEF Structure

```
TIMESTAMP SYSLOG_HOST PROCESS[PID]: CEF:version|vendor|product|version|signatureId|name|severity|extensions
```

**Example log line:**
```
2026-04022T17:30:3000+01:00 pac009765 SNIS_sendmsg[12904013]: CEF:0|SWIFT|Alliance Access|7.8.60|SNIS-28005|Emission Profile Deactivated|Low|cn1=2147594012 cn1Label=Event Sequence ID cn2=1 cn2Label=Is Alarm cs1=b56a1d0e-1234-51t5-9779-67c8909516gg sc1Label=Instance UUID cat= Communication msg=Emission  profile Pilot_nfieinbbiPF - Deactivated. dvchost=pac009765 dvc=10.73.172.2 dvcmac=00:50:54:CC:2D:14 deviceProcessName=SNIS_sendmsg shost=pac009765 src=10.73.172.2 dtz=Europe/London rt=1555887600000
```

### 3.2 CEF Header Fields

| Field | Value in Your Log | Description |
|---|---|---|
| CEF Version | `0` | CEF format version |
| Device Vendor | `SWIFT` | The vendor of the reporting device |
| Device Product | `Alliance Access` | The product name |
| Device Version | `7.8.60` | Software version of the device |
| Signature ID | `SNIS-28005` | Unique identifier for the event type |
| Event Name | `Emission Profile Deactivated` | Human-readable event description |
| Severity | `Low` | Event severity (Low / Medium / High / Very-High) |

---

## 4. CEF Extension Fields Explained

CEF extension fields use short-hand keys to save bandwidth in high-volume log pipelines. Each key group has a specific meaning:

---

### 4.1 `cn` — Custom Number Fields

| Field | Full Name | Type | Your Log Value | Meaning |
|---|---|---|---|---|
| `cn1` | Custom Number 1 | Integer | `2147594012` | Holds a custom numeric value — meaning defined by `cn1Label` |
| `cn1Label` | Label for cn1 | String | `Event Sequence ID` | Describes what `cn1` represents |
| `cn2` | Custom Number 2 | Integer | `1` | Holds a custom numeric value — meaning defined by `cn2Label` |
| `cn2Label` | Label for cn2 | String | `Is Alarm` | Describes what `cn2` represents — here: boolean `1 = true` |

> 💡 CEF supports `cn1` through `cn3` (3 custom number slots). Always pair `cnX` with `cnXLabel` so the field is self-describing.

---

### 4.2 `cs` — Custom String Fields

| Field | Full Name | Type | Your Log Value | Meaning |
|---|---|---|---|---|
| `cs1` | Custom String 1 | String | `b56a1d0e-1234-51t5-9779-67c8909516gg` | Holds a custom string value — meaning defined by `cs1Label` |
| `cs1Label` | Label for cs1 | String | `Instance UUID` | Describes what `cs1` represents — here: a UUID identifier |

> 💡 CEF supports `cs1` through `cs6` (6 custom string slots). Use `csX` for UUIDs, hostnames, usernames, or any vendor-specific string data.

---

### 4.3 `dvc` — Device Fields

| Field | Full Name | Type | Your Log Value | Meaning |
|---|---|---|---|---|
| `dvc` | Device Address | IP Address | `10.73.172.2` | IP address of the device that generated the event |
| `dvchost` | Device Hostname | String | `pac009765` | Hostname of the reporting device |
| `dvcmac` | Device MAC Address | MAC | `00:50:54:CC:2D:14` | MAC address of the network interface on the reporting device |
| `deviceProcessName` | Device Process Name | String | `SNIS_sendmsg` | The process on the device that generated the event |

> 💡 `dvchost` and `dvc` together identify exactly which machine generated the event — useful when multiple devices forward logs to the same collector.

---

### 4.4 `dtz` — Device Timezone

| Field | Full Name | Type | Your Log Value | Meaning |
|---|---|---|---|---|
| `dtz` | Device Timezone | String (TZ name) | `Europe/London` | The timezone of the device that generated the event |

> 💡 Always use `dtz` together with `rt` (receipt time) to correctly interpret timestamps. Without knowing the timezone, epoch conversion can be ambiguous.

---

### 4.5 `rt` — Receipt Time

| Field | Full Name | Type | Your Log Value | Meaning |
|---|---|---|---|---|
| `rt` | Receipt Time | Epoch milliseconds | `1555887600000` | Exact time the event occurred, in Unix epoch milliseconds |

> 💡 `rt=1555887600000` converts to **2019-04-22 01:00:00 UTC**. Use Logstash's `date` filter to parse `rt` into `@timestamp`.

---

## 5. Grok Pattern for This Log

### 5.1 Pattern Breakdown

| Log Part | Raw Value | Grok Pattern |
|---|---|---|
| Timestamp | `2026-04022T17:30:3000+01:00` | `%{NOTSPACE:timestamp}` |
| Syslog Host | `pac009765` | `%{HOSTNAME:syslog_host}` |
| Process Name | `SNIS_sendmsg` | `%{WORD:process_name}` |
| PID | `12904013` | `%{NUMBER:pid}` |
| CEF Version | `0` | `%{NUMBER:cef_version}` |
| Device Vendor | `SWIFT` | `%{WORD:device_vendor}` |
| Device Product | `Alliance Access` | `%{DATA:device_product}` |
| Device Version | `7.8.60` | `%{DATA:device_version}` |
| Signature ID | `SNIS-28005` | `%{DATA:signature_id}` |
| Event Name | `Emission Profile Deactivated` | `%{DATA:event_name}` |
| Severity | `Low` | `%{DATA:severity}` |
| Extensions | `cn1=... rt=...` | `%{GREEDYDATA:cef_extensions}` |

### 5.2 Full Grok Pattern

```
%{NOTSPACE:timestamp} %{HOSTNAME:syslog_host} %{WORD:process_name}\[%{NUMBER:pid}\]: CEF:%{NUMBER:cef_version}\|%{WORD:device_vendor}\|%{DATA:device_product}\|%{DATA:device_version}\|%{DATA:signature_id}\|%{DATA:event_name}\|%{DATA:severity}\|%{GREEDYDATA:cef_extensions}
```

### 5.3 Logstash Filter Configuration

```ruby
filter {
  grok {
    match => {
      "message" => "%{NOTSPACE:timestamp} %{HOSTNAME:syslog_host} %{WORD:process_name}\[%{NUMBER:pid}\]: CEF:%{NUMBER:cef_version}\|%{WORD:device_vendor}\|%{DATA:device_product}\|%{DATA:device_version}\|%{DATA:signature_id}\|%{DATA:event_name}\|%{DATA:severity}\|%{GREEDYDATA:cef_extensions}"
    }
    remove_field => ["message"]
  }

  # Parse key=value extension fields automatically
  kv {
    source      => "cef_extensions"
    field_split => " "
    value_split => "="
    target      => "cef"
  }

  # Convert rt (epoch ms) to @timestamp
  date {
    match  => ["[cef][rt]", "UNIX_MS"]
    target => "@timestamp"
  }
}
```

### 5.4 Expected Output

```json
{
  "timestamp":      "2026-04022T17:30:3000+01:00",
  "syslog_host":    "pac009765",
  "process_name":   "SNIS_sendmsg",
  "pid":            "12904013",
  "cef_version":    "0",
  "device_vendor":  "SWIFT",
  "device_product": "Alliance Access",
  "device_version": "7.8.60",
  "signature_id":   "SNIS-28005",
  "event_name":     "Emission Profile Deactivated",
  "severity":       "Low",
  "cef": {
    "cn1":               "2147594012",
    "cn1Label":          "Event Sequence ID",
    "cn2":               "1",
    "cn2Label":          "Is Alarm",
    "cs1":               "b56a1d0e-1234-51t5-9779-67c8909516gg",
    "dvchost":           "pac009765",
    "dvc":               "10.73.172.2",
    "dvcmac":            "00:50:54:CC:2D:14",
    "deviceProcessName": "SNIS_sendmsg",
    "shost":             "pac009765",
    "src":               "10.73.172.2",
    "dtz":               "Europe/London",
    "rt":                "1555887600000"
  }
}
```

---

## 6. CEF Extension Fields — Quick Reference

| Short Key | Full Meaning | Type | Notes |
|---|---|---|---|
| `cn1`–`cn3` | Custom Number 1–3 | Integer | Numeric custom fields; always paired with `cnXLabel` |
| `cn1Label`–`cn3Label` | Label for cnX | String | Describes what the corresponding `cnX` value means |
| `cs1`–`cs6` | Custom String 1–6 | String | String custom fields; always paired with `csXLabel` |
| `cs1Label`–`cs6Label` | Label for csX | String | Describes what the corresponding `csX` value means |
| `dvc` | Device Address | IP | IP of the device that sent the log |
| `dvchost` | Device Hostname | String | Hostname of the reporting device |
| `dvcmac` | Device MAC Address | MAC | MAC address of the device's NIC |
| `deviceProcessName` | Device Process Name | String | Process on the device that generated the event |
| `dtz` | Device Timezone | TZ String | Timezone of the device (e.g. `Europe/London`) |
| `rt` | Receipt Time | Epoch ms | Event time in Unix milliseconds; use `date` filter for `@timestamp` |
| `shost` | Source Hostname | String | Hostname of the traffic source |
| `src` | Source Address | IP | IP address of the traffic source |
| `cat` | Device Event Category | String | Category classification of the event |
| `msg` | Message | String | Human-readable message describing the event |

---

## 7. Debugging Tips

**1. Use Grok Debugger**
Visit [https://grokdebugger.com](https://grokdebugger.com) — paste your raw log and pattern to test interactively before deploying to Logstash.

**2. Watch for `_grokparsefailure`**
Any log that does not match your pattern gets tagged `_grokparsefailure` automatically. Monitor this tag to catch parsing errors.

**3. Escape special characters**
Brackets `[ ]`, pipe `|`, and dot `.` must be escaped with a backslash in Grok patterns:
```
\[  \]  \|  \.
```

**4. Use `kv` filter for extensions**
CEF extension fields are `key=value` pairs. The `kv` (key-value) filter parses them automatically — no need to write individual Grok patterns for each field.

**5. Use `date` filter for `rt`**
Convert `rt` (epoch milliseconds) into Logstash's `@timestamp` using the `date` filter with `UNIX_MS` format:
```ruby
date {
  match  => ["[cef][rt]", "UNIX_MS"]
  target => "@timestamp"
}
```

**6. `%{DATA}` vs `%{GREEDYDATA}`**
- Use `%{DATA}` **inside** pipe-delimited fields — it stops at the next delimiter
- Use `%{GREEDYDATA}` for the **last field** — it consumes everything to end of line

---

*Logstash Grok Parsing Reference — SWIFT Alliance Access CEF Logs*

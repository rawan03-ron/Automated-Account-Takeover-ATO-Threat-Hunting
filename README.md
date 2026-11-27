# 🕵️‍♀️ Threat Hunting Report: Automated Account Takeover (`ATO`)

**Threat Hunter:** Rawan Semrin  
**Program:** NCSC — Masar Cybersecurity Training (Proactive Threat Hunting & Log Correlation)  
**Telemetry Sources:** `web.jsonl` (Web Access) | `auth.csv` (Authentication Events) | `dns.csv` (DNS Queries)  
**Classification:** `TLP:WHITE` — Educational & Threat Hunting Portfolio Case Study  

---

## 1. Threat Hunting Hypothesis & Plan

### 1.1 Hypothesis Statement
> **If** an external adversary conducts a low-volume credential stuffing or brute-force campaign using headless or scripted HTTP clients (`python-requests`, `HeadlessChrome`, `okhttp`, `curl`), **then** telemetry will reveal pre-attack DNS lookups for the authentication domain followed by automated reconnaissance, repeated authentication failures across accounts, and eventual successful logins where `mfa=skipped`, **because** attackers script pre-login discovery and exploit weak MFA enforcement policies on non-interactive/scripted authentication flows.

### 1.2 Target Data Sources & Key Behavioral Signals
* **Data Sources:** `web.jsonl` (HTTP methods, URIs, User-Agents, status codes), `auth.csv` (login outcomes, MFA status, target usernames), and `dns.csv` (pre-authentication domain resolution patterns).
* **Key Signals Monitored:**
  * **Automation User-Agents:** `python-requests`, `curl/`, `HeadlessChrome`, `okhttp`, and `Go-http-client`.
  * **DNS-to-Auth Precursor:** Programmatic DNS queries for `login.example.com` occurring seconds before HTTP/auth bursts.
  * **Low-Volume Distributed Spread:** Credential testing spread across accounts (`anwar.h`, `cardinal.admin`) to evade static rate-limiting thresholds.
  * **MFA Bypass Anomaly:** Successful authentication events (`result=success`) accompanied by `mfa=skipped`.

---

## 2. Multi-Source Hunt Query (`SQL / Pseudocode`)

```sql
SELECT
    w.ip,
    w.ua,
    -- Calculate total login attempts within the 1-hour window
    (SUM(CASE WHEN a.result = 'failed' THEN 1 ELSE 0 END) +
     SUM(CASE WHEN a.result = 'success' THEN 1 ELSE 0 END)) AS attempts_1h,
    -- Flag MFA bypasses on successful logins
    SUM(CASE WHEN a.result = 'success' AND a.mfa = 'skipped' THEN 1 ELSE 0 END) AS mfa_bypass_count,
    -- Correlate pre-attack DNS resolutions
    COUNT(DISTINCT d.qname) AS dns_lookups
FROM web_logs w
JOIN auth_logs a
    ON w.ip = a.ip
    AND a.ts BETWEEN w.ts - INTERVAL '2 minutes' AND w.ts + INTERVAL '30 minutes'
LEFT JOIN dns_logs d
    ON w.ip = d.src_ip
    AND d.ts BETWEEN w.ts - INTERVAL '1 minute' AND w.ts
WHERE
    (w.ua LIKE ANY ('%python-requests%', '%curl/%', '%HeadlessChrome%', '%okhttp%', '%Go-http-client%'))
    -- False-Positive Exclusion Allowlist
    AND w.ua NOT LIKE ANY ('%kube-probe%', '%prometheus%', '%internal-monitor%')
GROUP BY w.ip, w.ua
HAVING attempts_1h >= 3
   AND (mfa_bypass_count >= 1 OR dns_lookups >= 1);
```

### False-Positive Handling & Tuning Note
* **Allowlist Exclusions:** Known internal health-checkers and synthetic monitoring agents (`kube-probe`, `prometheus`, `internal-monitor`) are explicitly excluded via `NOT LIKE ANY` filters to prevent benign operational noise.
* **Multi-Source Enrichment:** Joining `dns_logs` within a 1-minute pre-request window isolates scripted infrastructure that programmatically resolves `login.example.com` immediately prior to launching authentication requests.
---

## 3. Log Validation & Flagged Telemetry Events

Manual execution of the hunt logic across `web.jsonl`, `auth.csv`, and `dns.csv` surfaced five high-confidence malicious events confirming an active ATO campaign against **`anwar.h`**:

| Timestamp (`UTC`) | Source IP | Target User | User-Agent (`UA`) | Result / Status | MFA State | Hunt Flag Rationale |
| :---: | :--- | :--- | :--- | :---: | :---: | :--- |
| **`21:15:49Z`** | `203.0.113.45` | `—` | `HeadlessChrome/120.0` | `200 OK` | `N/A` | **Reconnaissance:** Headless browser probing `/password-reset` endpoint prior to credential attacks. |
| **`21:21:59Z`** | `192.0.2.221` | `anwar.h` | `okhttp/4.12.0` | `Success` | `Skipped` | **Initial ATO Compromise:** First unauthorized login into `anwar.h` via scripted mobile HTTP client bypassing MFA. |
| **`21:22:15Z`** | `203.0.113.45` | `—` | `python-requests/2.31` | `200 OK` | `N/A` | **Post-Compromise Discovery:** Automated script immediately enumerating `/account/recovery` post-entry. |
| **`21:29:44Z`** | `203.0.113.45` | `anwar.h` | `python-requests/2.31` | `Success` | `Skipped` | **Secondary ATO Access:** Second successful login for `anwar.h` from primary attack IP with MFA skipped. |
| **`21:48:30Z`** | `203.0.113.45` | `anwar.h` | `python-requests/2.31` | `Success` | `Skipped` | **Sustained Persistence:** Third successful automated login confirming ongoing account takeover. |

---

## 4. Analyst Executive Summary & Response Actions

### Attack Narrative & Operational Impact
The hunt uncovered a coordinated **Automated Account Takeover (`ATO`)** campaign primarily targeting user **`anwar.h`**, alongside probing against administrative accounts (`cardinal.admin`). The adversary executed a structured attack sequence: resolving `login.example.com` via DNS, probing `/password-reset` with `HeadlessChrome/120.0`, and conducting automated login attempts using `okhttp/4.12.0` and `python-requests/2.31`. Due to a conditional MFA enforcement flaw allowing scripted client flows to bypass second-factor challenges (`mfa=skipped`), the attacker achieved three unauthorized logins and immediately accessed sensitive endpoints (`/account/recovery`, `/account/settings`, `/api/profile`)—posing a critical risk of permanent account hijacking and personal data exfiltration.

### Immediate Containment Actions
* **Account Lockdown & Credential Reset:** Immediately revoke all active session tokens and force mandatory password resets for **`anwar.h`** and **`cardinal.admin`**, auditing `/account/recovery` for unauthorized email/phone changes.
* **Perimeter IP Blocking:** Block attacker source IPs **`203.0.113.45`** and **`192.0.2.221`** at the edge WAF and perimeter firewall.

### Strategic Hardening Steps
* **Strict MFA Enforcement:** Eliminate all `mfa=skipped` conditional bypass paths for external authentication requests regardless of client User-Agent or API endpoint.
* **Behavioral WAF & Bot Mitigation:** Deploy WAF rate-limiting and challenge rules targeting headless/scripted User-Agents (`python-requests`, `HeadlessChrome`, `okhttp`) exhibiting rapid DNS-to-login sequences.

---

## 5. Follow-Up Threat Hunting Pivots

1. **Infrastructure & User-Agent Clustering:** Pivot on `python-requests/2.31` and `okhttp/4.12.0` across adjacent `/24` ranges (e.g., `203.0.113.99`) and enrich ASN/hosting ownership to uncover broader attacker proxy infrastructure.
2. **DNS-to-Auth Latency Profiling:** Query all `dns.csv` to `auth.csv` pairs where an IP resolves `login.example.com` and hits `/api/auth/login` within **`< 10 seconds`**, catching scripted bots spoofing standard browser User-Agents.
3. **Enterprise-Wide `mfa=skipped` Audit:** Sweep all historical `auth.csv` records for `result=success` AND `mfa=skipped` across the entire user directory to identify any additional compromised accounts.

# AWS Cloud Forensics: Suspicious Access in the Cloud

A cloud forensics lab simulating a real-world incident response in AWS. Given suspicious login activity and possible data exfiltration, I analyzed three log sources to identify what happened, reconstruct the timeline, and write an incident report.

> **Scenario designed by:** Professor Luciana Wachholtz

---

## Scenario

A SOC detected suspicious login activity and possible data exfiltration from the company's cloud environment. I was given three log sources to determine who accessed the environment, which resources were touched, and whether or not data was exfiltrated. 

- **Date of incident:** March 18, 2025  
- **Cloud environment:** AWS (us-east-1) 
- **Alert:** AWS GuardDuty flagged anomalous API calls from an unfamiliar IP address
- **Impact suspected:** Data downloaded from the S3 bucket "sensitive-finance-reports". 

### Log Sources

- **CloudTrail Logs** (`cloudtrail_logs.json`): API call history and login events
- **S3 Access Logs** (`s3_access_logs.log`): object-level access to S3 buckets
- **VPC Flow Logs** (`vpc_flow_logs.log`): network traffic to and from servers inside the company's Virtual Private Cloud (VPC) 

---

## Step 1: Preserve Evidence & Verify Integrity

Before analysis, I generated SHA-256 hashes for each log file to establish a digital fingerprint. The same hashes can be recomputed at any time to confirm the files were not altered during the investigation.

`CertUtil -hashfile <filename> SHA256` 

| File | SHA-256 Hash |
|---|---|
| `cloudtrail_logs.json` | `32af1cbb45161367217bb6472000c33ad53dd7b186967576a9425f99355c78a5` |
| `s3_access_logs.log` | `bf6f73a02212a88a4f009992328c6fabe08f09faf753b8b33aaea751e583a86e` |
| `vpc_flow_logs.log` | `0dff20e93b8239d78fb2d4456c41ae7cf2f8d5bbea8798ad55ce7bf63d3776eb` |

I made working copies of each file for analysis and left the originals untouched. 

---

## Step 2: Log Analysis

I reviewed each log manually, since the dataset was small enough to examine record by record.

### CloudTrail Logs

CloudTrail records API calls made within the AWS environment. The log holds eight events, all by the IAM user analyst-user:

| Event | Count |
|---|---|
| `ConsoleLogin` | 2 |
| `ListBuckets` | 1 |
| `ListObjectsV2` | 1 |
| `GetObject` | 3 |
| `GetUserPolicy` | 1 |

Two logins were recorded for the same IAM user — one from a known IP using MFA, and a second from a suspicious external IP without MFA.

The two logins came from different IP addresses. The first, at 10:05 from 34.203.10.77, used MFA. The second, at 13:05 from 185.231.223.14, did not. Every later event came from 185.231.223.14.

The last event, at 13:10, after the downloads, is a GetUserPolicy call. GetUserPolicy returns a permissions policy attached directly to an IAM user, and the event's requestParameters field names the one requested: ReadFinanceReports. CloudTrail records the request but not the answer (responseElements is empty), so the policy's contents are not in the log. Looking up the account's own permissions suggests the attacker was checking what else the stolen identity could reach.

### S3 Access Logs

Three financial files were downloaded from the sensitive-finance-reports bucket within 20 seconds, all by 185.231.223.14, and all succeeded (HTTP status 200):

| File | Timestamp (UTC) | Bytes Transferred |
|---|---|---|
| `financial/2025/Q1/revenue-summary.csv` | 18/Mar/2025 13:08:30 | 20,480 |
| `financial/2025/Q1/payroll_extract.csv` | 18/Mar/2025 13:08:40 | 21,504 |
| `financial/2025/Q1/vendor_payouts.csv` | 18/Mar/2025 13:08:50 | 22,528 |

**Total data exfiltrated to the attacker's IP: 64,512 bytes**

These are the same three downloads as the CloudTrail GetObject events. They match on time, file, IP address and the account's principal ID, AIDA56789012EXAMPLE, which appears in both logs.

### VPC Flow Logs

I first sorted the three IP addresses in the flow logs into categories:

| Category | IP Address |
|---|---|
| Internal host | `10.0.2.45` |
| AWS S3 endpoint | `52.216.38.41` |
| Suspicious external IP | `185.231.223.14` |

`185.231.223.14` is the same IP as the suspicious login in CloudTrail and the downloads in the S3 access logs.

Each record shows one direction of a connection: source, destination, port, bytes and time. I converted the times from Unix time to UTC:

| Time (UTC) | Source → Destination | Port | Bytes |
|---|---|---|---|
| 13:08:20 – 13:08:50 | internal host `10.0.2.45` → S3 endpoint `52.216.38.41` | 443 | 18,500 |
| 13:08:55 – 13:09:20 | internal host `10.0.2.45` → S3 endpoint `52.216.38.41` | 443 | 17,200 |
| 13:11:00 – 13:11:50 | internal host `10.0.2.45` → **attacker's IP `185.231.223.14`** | 443 | 22,000 |

The third record is the most serious finding in the data. After the downloads, a host inside the company's network (network interface `eni-0abc123def4567890`) opened an HTTPS connection to the attacker's IP and sent 22,000 bytes. Flow logs record only addresses, ports and volume, not content, so I can't tell what was sent. 

The first two records show the same host talking to S3 while the downloads were happening. The downloads themselves did not go through this host. The S3 access logs show them going straight from the bucket to `185.231.223.14` over the internet, a path VPC flow logs cannot see.

---

## Step 3: Timeline Reconstruction

| Timestamp (UTC) | Source | Event | User / IP | Details |
|---|---|---|---|---|
| 2025-03-18 10:05:00 | CloudTrail | `ConsoleLogin` | `analyst-user` / `34.203.10.77` | Login with MFA. |
| 2025-03-18 13:05:00 | CloudTrail | `ConsoleLogin` | `analyst-user` / `185.231.223.14` | Login from a new IP. **No MFA.** |
| 2025-03-18 13:06:12 | CloudTrail | `ListBuckets` | `analyst-user` / `185.231.223.14` | Lists all S3 buckets in the account. |
| 2025-03-18 13:07:30 | CloudTrail | `ListObjectsV2` | `analyst-user` / `185.231.223.14` | Lists `sensitive-finance-reports/financial/2025/Q1/` (3 objects). |
| 2025-03-18 13:08:20 – 13:09:20 | VPC Flow | Connections | `10.0.2.45` → S3 endpoint | Internal host sends 35,700 bytes to S3. |
| 2025-03-18 13:08:30 | CloudTrail + S3 | `GetObject` | `analyst-user` / `185.231.223.14` | Downloads `revenue-summary.csv` (20,480 bytes). |
| 2025-03-18 13:08:40 | CloudTrail + S3 | `GetObject` | `analyst-user` / `185.231.223.14` | Downloads `payroll_extract.csv` (21,504 bytes). |
| 2025-03-18 13:08:50 | CloudTrail + S3 | `GetObject` | `analyst-user` / `185.231.223.14` | Downloads `vendor_payouts.csv` (22,528 bytes). |
| 2025-03-18 13:10:00 | CloudTrail | `GetUserPolicy` | `analyst-user` / `185.231.223.14` | Looks up the policy `ReadFinanceReports`. |
| 2025-03-18 13:11:00 – 13:11:50 | VPC Flow | Connection | `10.0.2.45` → `185.231.223.14` | **Internal host sends 22,000 bytes to the attacker's IP.** |

---

## Step 4: Analysis

**Who performed the suspicious activity?**  
The analyst-user credentials were used from 185.231.223.14.

**Was MFA used?**  
No. The 13:05 login has MFAUsed: No, while the 10:05 login used MFA.

**Which files were accessed?**  
`revenue-summary.csv`, `payroll_extract.csv`, and `vendor_payouts.csv`, all in the `sensitive-finance-reports` bucket.

**How much data was transferred?**  
64,512 bytes total across three files. 20,480 bytes were downloaded from `revenue-summary.csv`, 21,504 bytes from `payroll_extract.csv`, and 22,528 bytes from `vendor_payouts.csv`. Separately, internal host 10.0.2.45 sent 22,000 bytes of unknown content to the same IP.

**Which IAM permissions allowed this exfiltration?**  
The `analyst-user` account held `s3:ListAllMyBuckets`, `s3:ListBucket`, and `s3:GetObject` permissions, which allowed the account to enumerate and download bucket contents without restriction through the `ListBuckets`, `ListObjectsV2`, and `GetObject` calls. 

---

## Step 5: Evidence Handling

**Preservation:**  
I generated SHA-256 hashes when I received the files, to establish integrity baselines, and did all analysis on working copies, leaving the originals unmodified. I kept notes throughout so the process can be followed and repeated.

**Chain of Custody:**  
In this lab the evidence came straight from my professor, so the chain had one step. In a real case I would record every collection, transfer and analysis of the evidence: the time, who handled it, where it was stored, and each file's name, hash and source system, with every handler signing the record. In a cloud environment, CloudTrail and the S3 access logs are part of that record too, because they show who accessed what and when.

---

## Step 6: Incident Report

**Summary**: On March 18, 2025, between 13:05 and 13:11 UTC, the analyst-user credentials were used from external IP 185.231.223.14 without MFA. The attacker downloaded three financial files (64,512 bytes) from sensitive-finance-reports and looked up the account's permissions. An internal host, 10.0.2.45, also connected to the attacker's IP and sent it 22,000 bytes.

**Findings**:

At 10:05 UTC, analyst-user logged in from 34.203.10.77 with MFA. At 13:05 UTC, the same account logged in from 185.231.223.14 without MFA.
Between 13:06:12 and 13:08:50, that session listed the account's S3 buckets, listed the financial/2025/Q1/ folder, and downloaded revenue-summary.csv, payroll_extract.csv and vendor_payouts.csv.
At 13:10:00, it looked up the IAM policy ReadFinanceReports.
At 13:11:00–13:11:50, internal host 10.0.2.45 sent 22,000 bytes to 185.231.223.14 over HTTPS.
All activity was in AWS us-east-1.

**Containment**:

- Disable the analyst-user credentials and end any active sessions.
- Isolate the host behind eni-0abc123def4567890 (10.0.2.45) from the network, and capture its memory and a disk snapshot before shutting it down.
- Temporarily restrict access to sensitive-finance-reports.
- Copy the CloudTrail, S3 and VPC flow logs to a location the attacker cannot change.
- Block 185.231.223.14.

**Prevention**:

- Require MFA for all users. 
- Apply least privilege to IAM policies, starting with ReadFinanceReports.
- Add alerts on unusual access to sensitive buckets and on logins without MFA. CloudTrail was already enabled, which is how this incident was found.

## Reflection 

This lab put me in the role of a SOC analyst responding to a live cloud incident. I had no prior experience reading AWS logs, so I first had to understand their structure and terminology before I could work out what happened. 

CloudTrail logs the API operation, not the IAM permission behind it, so permissions have to be inferred from which calls succeeded. The S3 access logs follow a specific format: bucket owner, bucket name, timestamp, remote IP, request ID, operation, object key, HTTP status, and bytes sent. A `200` HTTP status confirmed each downloaded succeeded. Each VPC flow log record captured the source and destination IPs, ports, protocol, and whether the traffic was accepted or rejected. Destination port `443` indicates HTTPS traffic, and protocol `6` indicates TCP. 

No single log told the whole story. CloudTrail showed what actions were taken, the S3 access logs confirmed which files left the bucket and when, and the VPC flow logs showed the network path the data took. 

I also applied evidence handling principles from previous labs, including hashing files before analysis, working from copies, and keeping notes. What was different this time was the cloud environment where the evidence is log files rather than disk images or memory dumps. The chain of custody concept still applied directly, with the added point that CloudTrail and S3 logs themselves serve as part of the audit trail. 

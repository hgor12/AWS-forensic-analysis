# AWS Cloud Forensics — Suspicious Access in the Cloud

A cloud forensics lab simulating a real-world incident response scenario in AWS. Given suspicious login activity and potential data exfiltration, I investigated three log sources to identify the attacker, reconstruct the timeline, and produce an incident report. 

> **Scenario designed by:** Professor Luciana Wachholtz

---

## Scenario

A SOC detects a suspicious login activity and possible data exfiltration from your company's cloud environment. You have been given certain logs to investigate who accessed the environment, what reseources were touched, and whether or not data was exfiltrated. 

**Date of incident:** March 18, 2025  

**Cloud environment:** AWS GuardDuty Reports, anamalous API calls from unfamilar IP 

**Impact suspected:** Data downloaded from an S3 bucket named "sensitive-finance-reports". 

### Log Sources

- **CloudTrail Logs** (`cloudtrail_logs.json`) — API call history and login events
- **S3 Access Logs** (`s3_access_logs.log`) — object-level access to S3 buckets
- **VPC Flow Logs** (`vpc_flow_logs.log`) — network traffic records

---

## Step 1 — Preserve Evidence & Verify Integrity

Before analysis, SHA-256 hashes were generated for each log file to establish a digital fingerprint. The same hashes can be recomputed at any time to confirm the files were not altered during the investigation.

`CertUtil -hashfile <filename> SHA256` 

| File | SHA-256 Hash |
|---|---|
| `cloudtrail_logs.json` | `32af1cbb45161367217bb6472000c33ad53dd7b186967576a9425f99355c78a5` |
| `s3_access_logs.log` | `bf6f73a02212a88a4f009992328c6fabe08f09faf753b8b33aaea751e583a86e` |
| `vpc_flow_logs.log` | `0dff20e93b8239d78fb2d4456c41ae7cf2f8d5bbea8798ad55ce7bf63d3776eb` |

Working copies of each file were made for analysis, keeping the originals untouched.

---

## Step 2 — Log Analysis

### CloudTrail Logs

CloudTrail records API calls made within the AWS environment.

| Event | Count |
|---|---|
| `ConsoleLogin` | 2 |
| `ListBuckets` | 1 |
| `ListObjectsV2` | 1 |
| `GetObject` | 3 |

Two logins were recorded for the same IAM user — one from a known IP using MFA, and a second from a suspicious external IP without MFA.

### S3 Access Logs

Three sensitive financial files were downloaded from the `sensitive-finance-reports` bucket within a 20-second window:

| File | Timestamp (UTC) | Bytes Transferred |
|---|---|---|
| `financial/2025/Q1/revenue-summary.csv` | 18/Mar/2025 13:08:30 | 20,480 |
| `financial/2025/Q1/payroll_extract.csv` | 18/Mar/2025 13:08:40 | 21,504 |
| `financial/2025/Q1/vendor_payouts.csv` | 18/Mar/2025 13:08:50 | 22,528 |

**Total data exfiltrated: 64,512 bytes**

### VPC Flow Logs

| Category | IP Address |
|---|---|
| Internal host | `10.0.2.45` |
| AWS S3 endpoint | `52.216.38.41` |
| Suspicious external IP | `185.231.223.14` |

---

## Step 3 — Timeline Reconstruction

| Timestamp (UTC) | Event | User / IP | Details |
|---|---|---|---|
| 2025-03-18 10:05:00 | `ConsoleLogin` | `analyst-user` / `34.203.10.77` | Legitimate login. MFA used. |
| 2025-03-18 13:05:00 | `ConsoleLogin` | `analyst-user` / `185.231.223.14` | Suspicious login. **No MFA.** |
| 2025-03-18 13:06:12 | `ListBuckets` | `analyst-user` / `185.231.223.14` | Attacker enumerates all available S3 buckets. |
| 2025-03-18 13:07:30 | `ListObjectsV2` | `analyst-user` / `185.231.223.14` | Attacker browses contents of `sensitive-finance-reports/financial/2025/Q1/`. |
| 2025-03-18 13:08:30 | `GetObject` | `analyst-user` / `185.231.223.14` | Downloads `revenue-summary.csv` (20,480 bytes). |
| 2025-03-18 13:08:40 | `GetObject` | `analyst-user` / `185.231.223.14` | Downloads `payroll_extract.csv` (21,504 bytes). |
| 2025-03-18 13:08:50 | `GetObject` | `analyst-user` / `185.231.223.14` | Downloads `vendor_payouts.csv` (22,528 bytes). |

---

## Step 4 — Analysis

**Who performed the suspicious activity?**  
IAM user `analyst-user` operating from external IP `185.231.223.14`.

**Was MFA used?**  
No. The legitimate login at 10:05 used MFA; the attacker's login at 13:05 did not, suggesting MFA was bypassed or disabled for that session.

**Which files were accessed?**  
`revenue-summary.csv`, `payroll_extract.csv`, and `vendor_payouts.csv` — all from the `sensitive-finance-reports` bucket.

**How much data was transferred?**  
64,512 bytes total across three files. 20,480 bytes were downloaded from `revenue-summary.csv`, 21,504 bytes from `payroll_extract.csv`, and 22,528 bytes from `vendor_payouts.csv`. 

**Which IAM permissions allowed this exfiltration?**  
The `analyst-user` account held `s3:ListAllMyBuckets`, `s3:ListBucket`, and `s3:GetObject` permissions — enough to enumerate and download bucket contents without restriction through the `ListBuckets`, `ListObjectsV2`, and `GetObject` events. 

---

## Step 5 — Evidence Handling

**Preservation:**  
SHA-256 hashes were generated at the start of the investigation to establish file integrity baselines. Working copies were used for all analysis, leaving originals unmodified. Incident response notes were maintained throughout to keep the process transparent and reproducible.

**Chain of Custody:**  
Chain of custody would be documented by recording every instance the evidence was collected, transferred, or analyzed — including timestamps, the identity of each handler, and storage locations. In a cloud environment, CloudTrail and S3 access logs serve as a part of this record, providing timestamps and a trail of who accessed what and when. Each handler would sign the chain of custody form, and evidence would be described by file name, hash value, and source system.

---

## Step 6 — Incident Report

- The suspicious activity was performed using the IAM user analyst-user from the
external IP address 185.231.223.14.
- The attacker logged into the AWS console and downloaded sensitive files after
searching through the S3 resources (buckets and objects). Specifically, the actions
ConsoleLogin, ListBuckets, ListObjectsV2, GetObject led to the attacker downloading files from
the sensitive-finance-reports bucket.
- This activity all happened on 03/18/2025. First, analyst-user logged in at 10:05:00 UTC
from IP 34.203.10.77 using MFA. At 13:05:00 UTC, the same user logged in from a different IP
address (185.231.223.14) without MFA. Between 13:06:12 and 13:08:50, the attacker listed S3
buckets, listed objects in the sensitive-finance-reports bucket, and downloaded 3 financial
report files titled revenue_summary.csv, payroll_extract.csv, and vendor_payouts.csv.
- This activity occurred within Amazon Web Services ( s3.amazonaws.com) in the
us-east-1 region and targeted the sensitive-finance-reports bucket.
- The attacker used the compromised analyst-user account to carry out malicious activity.
MFA was not used from the attacker’s log-in, suggesting that the MFA was bypassed or
disabled for the session.
- For containment, I recommend to immediately disable or reset the compromised user
credentials and temporarily restrict access to the affected bucket. For prevention, I recommend
to require MFA for all users, apply least privilege IAM policies to limit access to sensitive data,
enable CloudTrail monitoring to detect suspicious activity, and implement alerts for sensitive file
downloads.

---

## Key Takeaways

- CloudTrail is the primary source for reconstructing *what happened* in AWS — every API call is logged with a timestamp, user, and source IP.
- The absence of MFA on a second login for the same account is a strong indicator of compromise.
- Cross-referencing CloudTrail, S3 access logs, and VPC flow logs together gives a complete picture: who logged in, what they accessed, and what left the network.
- IAM least privilege matters — overly broad permissions on `analyst-user` made this exfiltration possible.

## Reflection 

This lab put me in the role of a SOC analyst responding to a live cloud incident. I had no prior experience reading AWS logs, so I first had to first understand the structure and language of the logs before figuring out what happened. 

CloudTrail logs the API operation, not the IAM permission behind it. The S3 access logs have a specific format: bucket owner, bucket name, timestamp, remote IP, request ID, operation, object key, HTTP status, and bytes sent. A `200` HTTP status confirmed the downloaded succeded. Each VPC flow log captured the source and destination IPs, ports, protocol, and whether the traffic was accepted or denied. Destination port `443` indicated the traffic was HTTPS and protocol `6` indicated TCP. 

No single log told the story. CloudTrail showed what actions were taken, the S3 access los confirmed which files left the bucket and when, and the VPC flow logs showed the network path the data took. 

I also applied evidence handling principles I had built up in previous labs, including hashing files before analysis, working from copies, and maintaining notes. This specific lab time was in a cloud environment where the "evidence" is log files rather than memory dumps. The chain of custody concept translated directly, with the added fact that CloudTrail and S3 logs themselves serve as part of the audit trail. 

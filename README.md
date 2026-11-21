# AWS Cloud Forensics — Suspicious Access in the Cloud

A cloud forensics lab simulating a real-world incident response scenario in AWS. Given suspicious login activity and potential data exfiltration, I investigated three log sources to identify the attacker, reconstruct the timeline, and produce an incident report. 

> **Scenario designed by:** Professor Luciana Wachholtz

---

## Scenario

A SOC detected a suspicious login activity and possible data exfiltration from the company's cloud environment. I was given three log sources to determine who accessed the environment, which resources were touched, and whether or not data was exfiltrated. 

**Date of incident:** March 18, 2025  

**Cloud environment:** AWS (us-east-1) 

**Alert:** AWS GuardDuty flagged anomalous API calls from an unfamiliar IP address

**Impact suspected:** Data downloaded from the S3 bucket "sensitive-finance-reports". 

### Log Sources

- **CloudTrail Logs** (`cloudtrail_logs.json`) — API call history and login events
- **S3 Access Logs** (`s3_access_logs.log`) — object-level access to S3 buckets
- **VPC Flow Logs** (`vpc_flow_logs.log`) — network traffic records

---

## Step 1 — Preserve Evidence & Verify Integrity

Before analysis, I generated SHA-256 hashes for each log file to establish a digital fingerprint. The same hashes can be recomputed at any time to confirm the files were not altered during the investigation.

`CertUtil -hashfile <filename> SHA256` 

| File | SHA-256 Hash |
|---|---|
| `cloudtrail_logs.json` | `32af1cbb45161367217bb6472000c33ad53dd7b186967576a9425f99355c78a5` |
| `s3_access_logs.log` | `bf6f73a02212a88a4f009992328c6fabe08f09faf753b8b33aaea751e583a86e` |
| `vpc_flow_logs.log` | `0dff20e93b8239d78fb2d4456c41ae7cf2f8d5bbea8798ad55ce7bf63d3776eb` |

I made working copies of each file for analysis and left the originals untouched. 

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
| 2025-03-18 13:07:30 | `ListObjectsV2` | `analyst-user` / `185.231.223.14` | Attacker browses the contents of `sensitive-finance-reports/financial/2025/Q1/`. |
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
The `analyst-user` account held `s3:ListAllMyBuckets`, `s3:ListBucket`, and `s3:GetObject` permissions, which allowed the account to enumerate and download bucket contents without restriction through the `ListBuckets`, `ListObjectsV2`, and `GetObject` calls. 

---

## Step 5 — Evidence Handling

**Preservation:**  
SHA-256 hashes were generated at the start of the investigation to establish file integrity baselines. All analysis was done on working copies, leaving the originals unmodified. I kept incident response notes throughout to keep the process transparent and reproducible.

**Chain of Custody:**  
Chain of custody would be documented by recording every time the evidence was collected, transferred, or analyzed, including timestamps, the identity of each handler, and storage locations. In a cloud environment, CloudTrail and S3 access logs form part of this record, providing a timestamped trail of who accessed what and when. Each handler would sign the chain of custody form, and evidence would be described by file name, hash value, and source system.

---

## Step 6 — Incident Report

- The suspicious activity was performed through the compromised IAM user analyst-user from the external IP address 185.231.223.14.
- The attacker logged into the AWS console, enumerated S3 buckets and objects, and downloaded sensitive files from the `sensitive-finance-reports` bucket through the API actions `ConsoleLogin`, `ListBuckets`, `ListObjectsV2` and `GetObject`. 
- On March 18, 2025, 'analyst-user' logged in at 10:05:00 UTC
from IP 34.203.10.77 using MFA. At 13:05:00 UTC, the same user logged in from a different IP
address (185.231.223.14) without MFA. Between 13:06:12 and 13:08:50, the attacker listed S3
buckets, listed objects in the sensitive-finance-reports bucket, and downloaded three financial
report files titled revenue_summary.csv, payroll_extract.csv, and vendor_payouts.csv.
- The activity occurred within Amazon Web Services ( s3.amazonaws.com) in the
us-east-1 region and targeted the sensitive-finance-reports bucket.
- MFA was not used from the attacker’s log-in, suggesting it was bypassed or
disabled for that session.
- For containment, I recommend to immediately disable or reset the compromised user
credentials and temporarily restrict access to the affected bucket.
- For prevention, I recommend
to require MFA for all users, apply least privilege IAM policies to limit access to sensitive data, enable CloudTrail monitoring to detect suspicious activity, and set up alerts for sensitive file downloads.

## Reflection 

This lab put me in the role of a SOC analyst responding to a live cloud incident. I had no prior experience reading AWS logs, so I first had to first understand their structure and terminology before I could figure out what happened. 

CloudTrail logs the API operation, not the IAM permission behind it. The S3 access logs follow a specific format: bucket owner, bucket name, timestamp, remote IP, request ID, operation, object key, HTTP status, and bytes sent. A `200` HTTP status confirmed each downloaded succeeded. Each VPC flow log record captured the source and destination IPs, ports, protocol, and whether the traffic was accepted or rejected. Destination port `443` indicated HTTPS traffic, and protocol `6` indicated TCP. 

No single log told the whole story. CloudTrail showed what actions were taken, the S3 access logs confirmed which files left the bucket and when, and the VPC flow logs showed the network path the data took. 

I also applied evidence handling principles from previous labs, including hashing files before analysis, working from copies, and keeping notes. What was different this time was the cloud environment where the evidence is log files rather than disk images or memory dumps. The chain of custody concept still applied directly, with the added point that CloudTrail and S3 logs themselves serve as part of the audit trail. 

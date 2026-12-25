# 1. Cloud Misconfiguration Scanner

> Finds dangerous security mistakes in an AWS account, ranks them by severity, and explains how to fix each one.

| | |
|---|---|
| **Status** | Completed and tested on simulated AWS. Not yet tested on a real AWS account. |
| **Version** | 1.0.0 |

![Dashboard showing the results of a demo scan](docs/dashboard.png)

## Contents

[2. Overview](#2-project-overview) ·
[3. Problem](#3-problem-statement) ·
[4. Objectives](#4-objectives) ·
[5. Features](#5-key-features) ·
[6. Architecture](#6-system-architecture) ·
[7. Technology](#7-technology-stack) ·
[8. Pipeline](#8-project-workflow--pipeline) ·
[9. Structure](#9-project-structure) ·
[10. Installation](#10-installation--setup) ·
[11. Configuration](#11-configuration) ·
[12. Usage](#12-usage-guide) ·
[13. Screenshots](#13-screenshots--demonstrations) ·
[14. Results](#14-results--performance-evaluation) ·
[15. Security](#15-security-considerations) ·
[16. Testing](#16-testing) ·
[17. Limitations](#17-limitations) ·
[18. Roadmap](#18-future-enhancements--roadmap) ·
[19. Decisions](#19-challenges--technical-decisions) ·
[20. Contributing](#20-contributing) ·
[21. References](#21-acknowledgements--references)

## 2. Project Overview

**What it is.** A Python security scanner for AWS, with a web dashboard and a terminal command.

**What it does.** It reads the settings of S3 buckets, IAM roles, security groups, EC2
instances and disk snapshots, and looks for mistakes that could expose data or give an
attacker control. It only reads settings and never changes them.

**Who it is for.** Students learning cloud security, and developers or small teams who want a
quick check of an AWS account they own.

**What makes it different**

- **It works without an AWS account.** Demo mode builds a simulated account with 23 deliberate
  mistakes and scans it.
- **It explains each finding.** Every result says what is wrong, why it matters and how to fix it.
- **It is honest about gaps.** If a setting can't be read, the scan is marked incomplete rather
  than looking clean.

## 3. Problem Statement

**The problem.** AWS secures its infrastructure, but customers are responsible for configuring
what they run on it. One wrong setting can make private files public, open a database to the
internet, or give a small app full control of the account.

**Why it matters.** Attackers don't need advanced techniques to use these mistakes. In the 2019
Capital One breach, an attacker used a misconfigured firewall to obtain credentials from the EC2
metadata service, exposing the data of about 100 million people in the US.

**Limitations of existing approaches**

| Approach | Limitation |
|---|---|
| Checking by hand | Slow and easy to get wrong across many resources and regions |
| AWS Security Hub and similar services | Need an AWS account and setup, and usually cost money after a trial |
| Large open-source scanners, such as Prowler | Far more complete, but their hundreds of checks can overwhelm a beginner |

This project is a small, readable alternative for learning and quick checks. It is not a
replacement for those tools.

## 4. Objectives

1. Detect common, high-impact AWS misconfigurations automatically.
2. Rank findings so the most dangerous are fixed first.
3. Give a clear explanation and fix for every finding.
4. Avoid false alarms, for example when Block Public Access already protects a bucket.
5. Never change the scanned account.
6. Let anyone try it without an AWS account.

## 5. Key Features

- **Five security checks** across S3, IAM and EC2
- **Severity ranking**: Critical, High, Medium or Low, worst first
- **Multi-region scanning** of every region enabled for the account
- **Web dashboard** with charts, search, filters and scan history
- **Terminal report** and JSON export
- **Demo mode** using simulated AWS

**What is reported**

| Check | Reported when | Severity |
|---|---|---|
| S3 buckets | Anyone can change or delete data | Critical |
| | Anyone can read or list data | High |
| | Anyone can read the bucket's permission list | Medium |
| | Nothing is exposed, but Block Public Access is not fully on | Low |
| IAM roles | A full-admin role can be assumed by anyone | Critical |
| | A role has full admin access | High |
| Open ports | SSH, RDP, a database or another sensitive port is open to the internet | High |
| | Any other port, except 80 and 443, is open to the internet | Medium |
| EC2 instances | IMDSv1 is allowed and the instance has an IAM role to steal credentials from | High |
| | IMDSv1 is allowed, but the instance has no IAM role | Medium |
| EBS snapshots | A disk backup is public, so any AWS account can copy it | High |

## 6. System Architecture

```mermaid
flowchart TD
    AWS["Real AWS account"] --> Client["Connection (Boto3)"]
    Demo["Demo account (Moto)"] --> Client
    Client --> Checks["Checks: S3, IAM, ports, instances, snapshots"]
    Checks --> Rank["Engine: combines and ranks results"]
    Rank --> CLI["Terminal and JSON"]
    Rank --> API["FastAPI backend"]
    API <--> DB[("SQLite history")]
    API <--> UI["Web dashboard"]
```

**Components**

| Component | Responsibility |
|---|---|
| `scanner/aws_client.py` | Connects to real AWS or creates the simulated account |
| `scanner/engine.py` | Runs every check, combines the results and sorts them |
| `scanner/checks/` | One file per check; each returns findings and errors in the same format |
| `api/` | Starts scans, saves results and serves the dashboard |
| `frontend/` | Displays results and starts scans through the API |

**Data flow for a dashboard scan**

```mermaid
sequenceDiagram
    participant U as Dashboard
    participant A as FastAPI
    participant S as Scanner
    participant W as AWS or demo
    participant D as SQLite
    U->>A: POST /api/scans
    A->>S: Run scan
    S->>W: Read settings
    W-->>S: Settings
    S-->>A: Ranked findings and errors
    A->>D: Save scan
    A-->>U: Results as JSON
```

The scanner does not depend on the backend or dashboard, so the terminal command works on its own.

**API**

| Method and path | Purpose |
|---|---|
| `POST /api/scans` | Run a scan. Body: `{"mode": "demo"}` or `{"mode": "aws"}` |
| `GET /api/scans` | List the 50 most recent scans |
| `GET /api/scans/{id}` | Get one scan with its findings |

## 7. Technology Stack

| Category | Technologies |
|---|---|
| Language | Python 3 |
| Cloud access | Boto3 (AWS SDK for Python) |
| Backend | FastAPI, Uvicorn |
| Database | SQLite |
| Frontend | HTML, CSS, JavaScript, Chart.js |
| Terminal output | Rich |
| AWS simulation | Moto |
| Testing | pytest, HTTPX2 |

## 8. Project Workflow / Pipeline

1. **Start.** The user presses **Run scan** or runs the terminal command.
2. **Connect.** The scanner opens a session to real AWS, or creates and fills the demo account.
   It stops with a clear message if the credentials don't work.
3. **Collect.** Each check reads the settings it needs. EC2 checks do this in every enabled region.
4. **Analyze.** Rules decide whether each setting is dangerous, taking protections such as Block
   Public Access and policy conditions into account.
5. **Rank.** Each finding gets a severity, and the list is sorted worst first.
6. **Store.** Dashboard scans are saved in SQLite. Terminal scans are not.
7. **Report.** Results appear in the dashboard or the terminal, and can be exported as JSON.

## 9. Project Structure

```text
Cloud Misconfiguration/
├── scanner/
│   ├── checks/
│   │   ├── s3.py              # Public buckets
│   │   ├── iam.py             # Full-admin roles
│   │   ├── ports.py           # Ports open to the internet
│   │   ├── instances.py       # Instances that allow IMDSv1
│   │   └── snapshots.py       # Public disk snapshots
│   ├── reports/
│   │   ├── terminal.py        # Terminal table
│   │   └── json_report.py     # JSON export
│   ├── aws_client.py          # Connects to AWS or the demo account
│   ├── cli.py                 # Terminal command
│   ├── engine.py              # Runs the checks and ranks the results
│   ├── models.py              # Finding format and severity levels
│   ├── policies.py            # Reads AWS policy documents
│   └── regions.py             # Runs a check in every region
├── demo/
│   └── seed.py                # Creates the simulated, insecure account
├── api/
│   ├── main.py                # API routes and dashboard server
│   └── database.py            # Scan history
├── frontend/
│   ├── index.html
│   ├── style.css
│   └── app.js
├── tests/                     # Automated tests
├── docs/                      # README images
├── data/                      # Scan history, created on first run, not committed
├── pytest.ini
├── requirements.txt
├── .gitignore
└── README.md
```

## 10. Installation & Setup

**Prerequisites**

- Python 3.10 or newer (developed on 3.14)
- Windows PowerShell for the commands below. On macOS or Linux, replace
  `.\.venv\Scripts\python` with `.venv/bin/python`.
- An AWS account only if you want to scan real AWS

**Install.** From the project folder:

```powershell
python -m venv .venv
.\.venv\Scripts\python -m pip install -r requirements.txt
```

This installs everything listed in `requirements.txt`. Demo mode needs no other setup.

**Prepare a real AWS account (optional).** Only scan accounts you own or have permission to test.

1. Create an identity with the AWS managed policy `SecurityAudit`, which is read-only.
2. Set up a profile for it with the AWS CLI.

## 11. Configuration

The project has no configuration file and stores no keys. For real scans it uses your existing
AWS CLI setup.

| Setting | How to set it | Default |
|---|---|---|
| AWS profile, terminal | `--profile your-profile-name` | Your default profile |
| AWS profile, dashboard | `AWS_PROFILE` environment variable, set before starting the server | Your default profile |
| Starting region | `AWS_DEFAULT_REGION`, or the region in your profile | `us-east-1` |
| Dashboard port | `--port` when starting the server | `8000` |
| Database | Created automatically at `data/scans.db` | |

All enabled regions are scanned, whichever starting region is used.

> Never put AWS keys in this project's files or commit them to Git.

## 12. Usage Guide

**Start the dashboard**

```powershell
.\.venv\Scripts\python -m uvicorn api.main:app --port 8001
```

Open http://localhost:8001, choose an account and press **Run scan**. Press `Ctrl+C` in the
terminal to stop the server.

In the dashboard you can:

- select a finding to see why it matters and how to fix it
- search, or filter by severity and service
- select an earlier scan under **Scan history** to open it again

**Scan from the terminal**

Scan the demo account:

```powershell
.\.venv\Scripts\python -m scanner.cli --demo
```

Save the results as JSON too:

```powershell
.\.venv\Scripts\python -m scanner.cli --demo --json data\report.json
```

Scan a real account:

```powershell
.\.venv\Scripts\python -m scanner.cli --profile your-profile-name
```

| Exit code | Meaning |
|---|---|
| 0 | Scan completed |
| 1 | Scan completed, but some settings could not be read |
| 2 | Could not connect to AWS, or could not save the report |

## 13. Screenshots & Demonstrations

All images show real output from a demo scan. The dashboard overview is at the top of this page.

**Finding details and filters**

![EC2 findings with one opened to show the explanation and fix](docs/finding-details.png)

**Terminal report**

<details>
<summary>Show the full report</summary>

![Terminal report of a demo scan](docs/terminal.svg)

</details>

## 14. Results & Performance Evaluation

**Detection on the demo account**

| Service | Mistakes planted | Found | Critical | High | Medium | Low |
|---|---:|---:|---:|---:|---:|---:|
| S3 | 8 | 8 | 2 | 3 | 1 | 2 |
| IAM | 5 | 5 | 1 | 4 | 0 | 0 |
| EC2 | 10 | 10 | 0 | 7 | 3 | 0 |
| **Total** | **23** | **23** | **3** | **14** | **4** | **2** |

The account also contains 6 safe resources that look similar to the unsafe ones. None were
reported.

These numbers confirm that the rules work as designed. They are **not** an accuracy measurement:
the demo was written alongside the scanner, so accuracy, precision and recall on real accounts
are unknown.

**Speed.** Ten demo scans in a row on one Windows laptop:

| Stage | Median | Slowest |
|---|---:|---:|
| Whole demo scan, including creating the account | 1.9 s | 3.4 s |
| Running the checks only | 1.1 s | 1.3 s |

Real scans will be slower, because they depend on the network, AWS's response times and the
number of resources.

## 15. Security Considerations

| Area | Approach |
|---|---|
| Access to AWS | Scans only call AWS operations that read settings. A read-only identity is recommended. |
| Secrets | Uses your AWS CLI profile. The project never asks for, stores or displays keys. |
| Dashboard access | There is no login. The server accepts connections only from your own computer by default. |
| Requests from other websites | Unknown host names are rejected, and scans can only be started with a JSON request, which other sites cannot send. |
| Untrusted names | Resource names are shown as plain text, and a Content Security Policy limits which scripts can run. |
| Third-party script | Chart.js is pinned to one version and verified with an integrity hash. |
| Demo isolation | Demo mode ignores your AWS settings and uses fake credentials. |

**Known security limits**

- Scan results are stored unencrypted in `data/scans.db` and list the account's weak spots, so
  protect that file. Git ignores it.
- The connection to the dashboard is plain HTTP. Do not expose it to a network without adding a
  login and HTTPS.

## 16. Testing

All 77 tests pass. They run against simulated AWS and need no account.

| Type | What it covers | Files |
|---|---|---|
| Unit and rule tests (63) | Each check with unsafe settings, safe settings and denied access | `test_s3.py`, `test_iam.py`, `test_ports.py`, `test_instances.py`, `test_snapshots.py` |
| Integration and functional (14) | Full demo scan, terminal command, API, database and connection failures | `test_scan.py`, `test_api.py` |

The API tests include security cases: unknown host names, requests in the format other websites
can send, and overlapping scans. The dashboard's appearance and filters were checked by hand in a
browser.

Run everything:

```powershell
.\.venv\Scripts\python -m pytest
```

Run one file:

```powershell
.\.venv\Scripts\python -m pytest tests\test_s3.py -v
```

## 17. Limitations

- **Not yet tested on a real AWS account.** Moto does not copy AWS perfectly.
- **Some findings may already be blocked elsewhere.** `Deny` rules, IAM permissions boundaries,
  network ACLs and routing are not evaluated.
- **An open port is reported even if nothing uses that security group.**
- **Not checked:** IAM users and groups, permissions on individual S3 objects, launch templates,
  and other AWS services such as RDS.
- **Demo results never change,** so the "Findings per scan" chart is only useful with a real account.
- **One scan at a time.** The dashboard rejects a second scan while one is running.
- **The charts need an internet connection** to load Chart.js. The tables work without it.

## 18. Future Enhancements / Roadmap

- [ ] Test on a real AWS sandbox account
- [ ] Report open ports only when an instance can really be reached
- [ ] Check IAM users, including missing MFA and old access keys
- [ ] Find unencrypted disks and databases
- [ ] Check launch templates for IMDSv1
- [ ] Evaluate `Deny` rules and permissions boundaries
- [ ] Run scans on a schedule and send alerts for new findings
- [ ] Map findings to the CIS AWS Foundations Benchmark
- [ ] Add a login so the dashboard can be shared safely

## 19. Challenges & Technical Decisions

**Decisions**

| Decision | Reason |
|---|---|
| Keep the scanner separate from the web app | It can be used and tested on its own, and a new check needs no dashboard changes |
| Python and Boto3 | Boto3 is the official AWS SDK for Python |
| SQLite | One local user needs no database server |
| Plain JavaScript, not React | A single page doesn't need a framework or build step |
| Report unreadable settings as errors | A permission problem must never look like a clean result |

**Problems solved**

- **Public settings are not always public.** Block Public Access can override a bucket's policy or
  ACL, at bucket or account level. The scanner combines both levels before reporting.
- **`Principal: "*"` is not always public.** A policy may limit it to one organisation or network.
  The scanner recognises conditions that truly restrict access, and ignores ones that are easy to
  fake, such as `aws:Referer`.
- **Moto had gaps.** It returned incomplete public ACLs, ignored the filter for public snapshots,
  and lacked the call for the regional snapshot-sharing setting. Tests set exact permissions, the
  scanner confirms each snapshot's sharing itself, and demo mode supplies the missing answer.
- **Demo mode affects the whole process.** Moto redirects every AWS call while active, so a demo
  scan overlapping a real one could mix results. The backend allows only one scan at a time.
- **Many regions are slow to scan in turn.** EC2 checks read up to eight regions at once.

## 20. Contributing

1. Fork the repository and create a branch.
2. Make your change and add tests for it.
3. Run the full test suite.
4. Open a pull request describing the change and why it is needed.

**To add a check:**

1. Write a function in `scanner/checks/` that takes a Boto3 session and returns a `CheckResult`.
2. Add it to `CHECKS` in `scanner/engine.py`.
3. Add tests for unsafe settings, safe settings and denied access.
4. Add an example to `demo/seed.py` and update the expected totals in the tests.

Never include real AWS keys, account IDs or scan results in an issue or pull request.

## 21. Acknowledgements & References

**Open-source tools**

- [Boto3](https://boto3.amazonaws.com/v1/documentation/api/latest/index.html)
- [Moto](https://docs.getmoto.org/)
- [FastAPI](https://fastapi.tiangolo.com/)
- [Chart.js](https://www.chartjs.org/)
- [Rich](https://rich.readthedocs.io/)
- [pytest](https://docs.pytest.org/)
- [Prowler](https://github.com/prowler-cloud/prowler), a complete open-source cloud security scanner

**AWS documentation**

- [Shared responsibility model](https://aws.amazon.com/compliance/shared-responsibility-model/)
- [Blocking public access to S3](https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html)
- [IAM security best practices](https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html)
- [EC2 instance metadata service](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/configuring-instance-metadata-service.html)
- [Block public access for EBS snapshots](https://docs.aws.amazon.com/ebs/latest/userguide/block-public-access-snapshots.html)

**Background**

- [Capital One: facts about the 2019 incident](https://www.capitalone.com/digital/facts2019/)

No external datasets were used. The demo data is created by `demo/seed.py`.

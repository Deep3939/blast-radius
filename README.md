# 💥 Blast Radius

[![CI](https://github.com/Deep3939/blast-radius/actions/workflows/ci.yml/badge.svg)](https://github.com/Deep3939/blast-radius/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

**AI-powered AWS change impact analysis. Know what breaks before you break it.**

Blast Radius introspects your real AWS infrastructure, builds a dependency graph, and uses AI to predict the downstream impact of a proposed change — before you make it.

Unlike tools that guess based on config descriptions, Blast Radius runs **deterministic graph traversal** over your live account first, then uses an LLM to explain and prioritize the verified findings. The AI cannot hallucinate blast radius — it can only reason over what the graph already proved.

---

## What It Does

1. **Pulls your live AWS infrastructure** via Boto3 (VPCs, Subnets, Security Groups, Network ACLs, EC2 instances, RDS instances, VPC-attached Lambda functions)
2. **Builds a directed dependency graph** — who references whom, what's attached to what
3. **Simulates the proposed change** in memory without touching your account
4. **Computes the blast radius** — directly and indirectly affected resources, severed connections, new access paths opened
5. **Generates an AI narrative** via Amazon Bedrock — human-readable summary, impact analysis, and a safer alternative

---

## Demo (no AWS account needed)

```bash
git clone https://github.com/Deep3939/blast-radius
cd blast-radius
pip install -r requirements.txt

# Run against the bundled example snapshot
python main.py \
  --snapshot snapshots/example_snapshot.json \
  --sg sg-0example002 \
  --change remove_rule \
  --port 8080 \
  --source sg-0example001 \
  --no-ai
```

Expected output:
```
BLAST RADIUS REPORT — CRITICAL

Change: Remove inbound rule from sg-0example002: protocol=tcp, ports=8080-8080, sources=['sg-0example001']

Directly affected (6 resources):
  → db-tier-sg (SecurityGroup)
  → app-server-2 (EC2Instance)
  → web-tier-sg (SecurityGroup)
  → app-server-1 (EC2Instance)
  → production-vpc (VPC)
  → image-processor (LambdaFunction)

Indirectly affected (4 resources):
  ⟶  web-server-1 (EC2Instance)
  ⟶  db-primary (EC2Instance)
  ⟶  db-replica (EC2Instance)
  ⟶  db-0example001 (RDSInstance)

Severed connections (3):
  ✗ web-server-1 → app-server-1
  ✗ web-server-1 → app-server-2
  ✗ web-server-1 → image-processor
```

### Network ACL example

Changes aren't limited to security groups — Blast Radius also simulates Network
ACL rule changes, which apply at the subnet boundary rather than per-instance:

```bash
python main.py \
  --snapshot snapshots/example_snapshot.json \
  --sg acl-0example001 \
  --change add_nacl_rule \
  --rule-number 90 \
  --action allow \
  --protocol tcp \
  --port 22 \
  --cidr 0.0.0.0/0 \
  --no-ai
```

Expected output:
```
BLAST RADIUS REPORT — CRITICAL

Change: Add inbound rule to acl-0example001: rule 90 allow tcp port 22 from 0.0.0.0/0

Directly affected (1 resources):
  → prod-private-1b (Subnet)

Indirectly affected (4 resources):
  ⟶  app-server-2 (EC2Instance)
  ⟶  db-replica (EC2Instance)
  ⟶  db-0example001 (RDSInstance)
  ⟶  image-processor (LambdaFunction)

New access paths opened (4):
  + Internet (IPv4) → app-server-2
  + Internet (IPv4) → db-replica
  + Internet (IPv4) → db-0example001
  + Internet (IPv4) → image-processor
```

---

## Live AWS Usage

```bash
# Pull your real infrastructure and save a snapshot
python main.py --live --region us-east-1 --save

# Simulate removing a security group rule
python main.py --live \
  --sg sg-YOUR_SG_ID \
  --change remove_rule \
  --port 5432 \
  --source sg-YOUR_SOURCE_SG

# Use a saved snapshot with AI narrative
python main.py \
  --snapshot snapshots/snapshot.json \
  --sg sg-YOUR_SG_ID \
  --change remove_rule \
  --port 5432 \
  --source 0.0.0.0/0
```

---

## IAM Setup

Create a read-only IAM policy for the introspection role:

```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Action": [
      "ec2:DescribeVpcs",
      "ec2:DescribeSubnets",
      "ec2:DescribeSecurityGroups",
      "ec2:DescribeInstances",
      "ec2:DescribeNetworkAcls",
      "rds:DescribeDBInstances",
      "lambda:ListFunctions"
    ],
    "Resource": "*"
  },
  {
    "Effect": "Allow",
    "Action": ["bedrock:InvokeModel"],
    "Resource": [
      "arn:aws:bedrock:*:*:inference-profile/us.anthropic.claude-sonnet-4-6",
      "arn:aws:bedrock:*::foundation-model/anthropic.claude-sonnet-4-6"
    ]
  }]
}
```

---

## Architecture

```
AWS Account (read-only)
        │
        ▼
  graph_builder.py     ← Boto3 introspection → NetworkX directed graph
        │
        ▼
  simulator.py         ← Apply proposed change to in-memory copy → compute blast radius
        │
        ▼
  ai_narrator.py       ← Send verified graph delta to Claude via Bedrock → human narrative
        │
        ▼
  main.py (CLI)        ← Orchestrates all three layers, prints report
```

**Key design decision:** The LLM receives only the structured, verified output of the graph traversal — not raw AWS config. This means it explains and prioritizes real findings rather than inferring from descriptions. Hallucination is structurally constrained.

---

## Project Structure

```
blast-radius/
├── main.py                          # CLI entry point
├── requirements.txt
├── src/
│   ├── graph_builder.py             # Layer 1: AWS introspection + graph construction
│   ├── simulator.py                 # Layer 2: Change simulation + blast radius computation
│   └── ai_narrator.py              # Layer 3: AI narrative via Amazon Bedrock
└── snapshots/
    └── example_snapshot.json        # Sanitized example — run without AWS credentials
```

---

## Roadmap

- [x] Lambda function support (VPC-attached Lambdas)
- [x] RDS instance support
- [x] Network ACL rule change simulation
- [ ] Terraform plan file as change input (instead of CLI flags)
- [ ] Web UI (Streamlit)
- [ ] Multi-region graph support

---

## Built With

- [Boto3](https://boto3.amazonaws.com/v1/documentation/api/latest/index.html) — AWS SDK for Python
- [NetworkX](https://networkx.org/) — Graph construction and traversal
- [Amazon Bedrock](https://aws.amazon.com/bedrock/) — AI narrative via Claude

---

*Built by [Dipen Patel](https://linkedin.com/in/dipenpatel-aws)*

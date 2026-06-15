# Blast Radius — Claude Code Context

## What This Project Is

Blast Radius is an AI-powered AWS change impact analysis tool. It answers:
**"What breaks if I make this change to my AWS infrastructure?"**

This is a portfolio project built by Dipen Patel (AWS Technical Account Manager,
actively job hunting for FDE / Solutions Architect / Platform Engineer roles).
The goal is a project that stands out — novel, AI-heavy, and grounded in real
operational experience across 1,000+ AWS support cases and enterprise TAM work.

---

## The Core Design Decision (Important)

Most "AI + AWS" tools send raw config to an LLM and ask it to guess impact.
That approach hallucinates. Blast Radius does something different:

1. **Layer 1 (graph_builder.py)** — deterministic Boto3 introspection builds a
   real dependency graph. This is ground truth.
2. **Layer 2 (simulator.py)** — deterministic graph traversal computes blast
   radius. No AI. No guessing.
3. **Layer 3 (ai_narrator.py)** — LLM receives ONLY the verified graph delta and
   writes a human narrative. It cannot contradict the graph.

This separation is the key architectural talking point in interviews. Preserve it.

---

## Current State (What's Already Built)

All files are in `src/`. The project runs and is tested.

### src/graph_builder.py
- Connects to live AWS via Boto3 (uses local credential chain, never hardcoded)
- Pulls: VPCs, Subnets, Security Groups, Network ACLs, EC2 Instances, RDS Instances, VPC-attached Lambda Functions
- Builds a NetworkX DiGraph with typed nodes and edges
- Node types: VPC, Subnet, SecurityGroup, NetworkAcl, EC2Instance, RDSInstance, LambdaFunction, Internet
- Edge types: CONTAINS, ATTACHED_TO, REFERENCES (SG→SG or SG→Internet rules), PROTECTS (NetworkAcl→Subnet)
- RDS: `rds_client.describe_db_instances()` (paginated) — node per DB instance,
  `Subnet CONTAINS RDSInstance` for each subnet in its DB subnet group,
  `RDSInstance ATTACHED_TO SecurityGroup` for active VPC security groups
- Lambda: `lambda_client.list_functions()` (paginated) — only functions with a
  non-empty `VpcConfig` become nodes (non-VPC Lambdas aren't part of SG-based
  reachability), `Subnet CONTAINS LambdaFunction`, `LambdaFunction ATTACHED_TO SecurityGroup`
- NACL: `ec2.describe_network_acls()` (paginated) — node per NACL with
  `inbound_rules`/`outbound_rules` flattened from `Entries` (rule_number,
  action, protocol, from_port, to_port, cidr; protocol numbers normalized to
  SG-style names via `NACL_PROTOCOL_NAMES`, sorted by rule_number),
  `VPC CONTAINS NetworkAcl`, `NetworkAcl PROTECTS Subnet` for each association
- `INTERNET_CIDRS` maps `0.0.0.0/0` / `::/0` to a dedicated `Internet` node so
  public exposure is a first-class part of the graph, not just a string in a
  rule's `sources` list
- `build_graph()` — live AWS pull
- `save_snapshot()` — serialize graph to JSON
- `load_snapshot()` — load from JSON (identical interface to build_graph)
- The snapshot pattern means anyone can clone the repo and run it without AWS creds

### src/simulator.py
- `ProposedChange` dataclass — change_type, sg_id (SG or NACL id), rule
- `BlastRadiusReport` dataclass — the structured output handed to Layer 3
- `simulate_change()` — applies change to in-memory copy of graph (never mutates original)
- Supports: remove_rule, add_rule, delete_sg (security groups), add_nacl_rule, remove_nacl_rule (network ACLs)
- For SG changes, computes: directly_affected, indirectly_affected (BFS up to 3 hops), severed_paths, new_paths, severity
- For NACL changes (`_analyze_nacl_change`), the blast radius is computed
  differently — NACLs apply at the subnet boundary, not via ATTACHED_TO edges:
  - directly_affected = the subnets the NACL `PROTECTS`
  - indirectly_affected = `COMPUTE_TYPES` resources inside those subnets
  - severed/new paths = whether the changed rule's exact CIDR/protocol/port
    flips the NACL's allow/deny verdict (`_nacl_allows`, first-match-wins by
    rule_number, default deny), applied to every resource in the subnet
- `_find_path_changes()` — rule-aware severed/new path detection. For each
  endpoint named in the changed rule's `sources` (an instance via SG
  reference, or the special `internet` endpoint for `0.0.0.0/0`/`::/0`), it
  directly evaluates the affected SG's inbound rules for that EXACT
  protocol/port before and after the change via `_is_reachable`/`_sg_allows`.
  This deliberately does NOT use generic `nx.has_path` — an unrelated rule on
  a different port must never mask (or fake) a real change in access.
- `COMPUTE_TYPES = {"EC2Instance", "RDSInstance", "LambdaFunction"}` — any
  resource type with an `attached_sgs` list. Used everywhere the simulator
  used to special-case `"EC2Instance"` (directly/indirectly affected, path
  resolution, reachability). Adding a new SG-attachable resource type means
  adding it here, not threading new type checks through simulator.py.
- `_compute_severity()` — deterministic severity scoring (LOW/MEDIUM/HIGH/CRITICAL).
  A new path from `internet` is always CRITICAL regardless of affected count.

### src/ai_narrator.py
- Calls Claude 3.5 Sonnet via Amazon Bedrock (bedrock-runtime)
- `generate_narrative()` — takes BlastRadiusReport, returns structured dict
- Returns: summary, impact_analysis, safer_alternative, risk_level_explanation
- Prompt explicitly instructs LLM to reason only over verified graph data
- Handles JSON parsing + graceful fallback if response isn't clean JSON

### main.py
- CLI entry point using argparse
- Flags: --live, --snapshot, --region, --profile, --save, --sg, --change, --port, --protocol, --source, --no-ai
- Orchestrates all three layers, prints formatted report

### snapshots/example_snapshot.json
- Sanitized 3-tier web/app/db architecture (web-server → app-server → db), plus
  one RDS instance (db-0example001, attached to db-tier-sg), one VPC-attached
  Lambda function (image-processor, attached to app-tier-sg), and one Network
  ACL (acl-0example001, protecting prod-private-1b) to exercise the new node types
- SG demo: `python main.py --snapshot snapshots/example_snapshot.json --sg sg-0example002 --change remove_rule --port 8080 --source sg-0example001 --no-ai`
- NACL demo (opens SSH from the internet to everything in prod-private-1b — CRITICAL):
  `python main.py --snapshot snapshots/example_snapshot.json --sg acl-0example001 --change add_nacl_rule --rule-number 90 --action allow --protocol tcp --port 22 --cidr 0.0.0.0/0 --no-ai`
- Real snapshot.json (from live AWS) is gitignored

---

## Roadmap — What To Build Next

Priority order:

### 1. Streamlit web UI
- Replace CLI with a web interface
- Left panel: graph visualization (use pyvis or plotly for interactive graph)
- Right panel: proposed change inputs + blast radius report
- Highlight affected nodes in red on the graph when a change is simulated
- This makes the demo 10x more impressive for portfolio/interviews

### 2. Terraform plan file as input
- Parse `terraform plan -out=plan.json` output
- Extract resource changes automatically instead of manual CLI flags
- This is the FDE-killer feature — real engineers use Terraform, not manual CLI flags

### 3. Multi-region support
- graph_builder.py currently pulls one region
- Add `--regions us-east-1,us-west-2` flag
- Merge graphs, add cross-region edges where they exist

### 4. ALB/NLB and ECS/Fargate support
- Same pattern as RDS/Lambda: new node types, `ATTACHED_TO SecurityGroup`
  edges, plug straight into the existing `COMPUTE_TYPES`-based simulator logic

---

## Conventions & Constraints

**AWS credentials:** Always use Boto3's default credential chain. Never accept
credentials as arguments or store them anywhere. The tool assumes `aws configure`
or environment variables are set.

**Graph immutability:** simulator.py always deep-copies the graph before applying
changes. The source graph G is never mutated. This is non-negotiable.

**AI layer constraint:** ai_narrator.py must never be changed to send raw AWS
config to the LLM. It only receives BlastRadiusReport. If the AI needs more
context, add fields to BlastRadiusReport — don't pass raw Boto3 responses.

**Snapshot pattern:** Any new resource type added to graph_builder.py must also
work from a saved snapshot. The load_snapshot / save_snapshot pattern must remain
the same JSON structure. Add new node/edge types to example_snapshot.json too.

**IAM:** The read-only IAM policy in README.md must be updated whenever new
Boto3 describe calls are added. Keep it minimal — only what's needed.

**Python version:** 3.11+. Use dataclasses, type hints, f-strings throughout.
Match the existing code style — docstrings on every function, inline comments
on non-obvious logic.

---

## Interview Talking Points (Don't Break These)

These are the architectural decisions that make this project stand out in
interviews. Don't change them without a strong reason:

1. **Deterministic ground truth before AI** — graph traversal proves blast radius,
   LLM only explains it. This is the answer to "how do you know the AI is right?"

2. **Snapshot pattern** — live introspection + JSON serialization means the tool
   is both real (runs against live AWS) and reproducible (anyone can clone and run).

3. **Deep copy before simulation** — the original graph is never mutated.
   Allows running multiple what-if scenarios against the same snapshot.

4. **BFS capped at 3 hops** — a deliberate engineering decision. Beyond 3 hops,
   impact claims become too speculative. The tool is honest about its confidence bounds.

5. **Structured prompt output** — ai_narrator.py asks for JSON, not prose. This
   makes the output programmatically usable, not just human-readable.

---

## Project Owner Context

- Dipen Patel, AWS Technical Account Manager
- Target roles: Forward Deployed Engineer, Solutions Architect, Platform Engineer
- Python level: comfortable end-to-end with Googling
- Has personal AWS account with Bedrock access (needs to enable Claude 3.5 Sonnet model)
- GitHub profile being created — this is the flagship project
- LinkedIn: linkedin.com/in/dipenpatel-aws

---

## Running The Project

```bash
# Install deps
pip install -r requirements.txt

# Demo (no AWS needed)
python main.py --snapshot snapshots/example_snapshot.json --sg sg-0example002 --change remove_rule --port 8080 --source sg-0example001 --no-ai

# Live pull + save snapshot
python main.py --live --region us-east-1 --save

# Full simulation with AI
python main.py --live --sg sg-YOURID --change remove_rule --port 5432 --source sg-SOURCEID
```

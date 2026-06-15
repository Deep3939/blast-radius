"""
main.py — CLI entry point for Blast Radius

Usage:
  # Pull from live AWS account and save snapshot
  python main.py --live --region us-east-1

  # Simulate a change against live account
  python main.py --live --sg sg-0abc1234 --change remove_rule --port 5432 --source sg-0xyz9999

  # Run against a saved snapshot (no AWS credentials needed)
  python main.py --snapshot snapshots/snapshot.json --sg sg-0abc1234 --change remove_rule --port 5432 --source 0.0.0.0/0
"""

import argparse
import json
import sys
import os

# Windows consoles default to a legacy codepage that can't render the
# box-drawing characters used in the report output.
if sys.platform == "win32":
    sys.stdout.reconfigure(encoding="utf-8")

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from src.graph_builder import build_graph, save_snapshot, load_snapshot
from src.simulator import simulate_change, ProposedChange
from src.ai_narrator import generate_narrative


def main():
    parser = argparse.ArgumentParser(
        description="Blast Radius — AI-powered AWS change impact analysis"
    )
    parser.add_argument("--live", action="store_true",
        help="Pull live data from AWS (uses your configured AWS credentials)")
    parser.add_argument("--snapshot", type=str, default="snapshots/snapshot.json",
        help="Path to a saved snapshot file (default: snapshots/snapshot.json)")
    parser.add_argument("--region", type=str, default="us-east-1",
        help="AWS region to introspect (default: us-east-1)")
    parser.add_argument("--profile", type=str, default=None,
        help="AWS CLI profile name (optional)")
    parser.add_argument("--save", action="store_true",
        help="Save a snapshot after pulling live data")

    # Change specification
    parser.add_argument("--sg", type=str,
        help="ID of the resource to simulate a change on — a security group "
             "(sg-...) for *_rule/delete_sg changes, or a network ACL (acl-...) "
             "for *_nacl_rule changes")
    parser.add_argument("--change", type=str,
        choices=["remove_rule", "add_rule", "delete_sg", "add_nacl_rule", "remove_nacl_rule"],
        help="Type of change to simulate")
    parser.add_argument("--port", type=int,
        help="Port number for the rule being added/removed")
    parser.add_argument("--protocol", type=str, default="tcp",
        help="Protocol for the rule (default: tcp)")
    parser.add_argument("--source", type=str,
        help="Source CIDR or security group ID for the rule (e.g. 0.0.0.0/0 or sg-0xyz) "
             "— used by add_rule/remove_rule")

    # NACL-specific fields
    parser.add_argument("--rule-number", type=int,
        help="NACL rule number (required for add_nacl_rule/remove_nacl_rule)")
    parser.add_argument("--action", type=str, choices=["allow", "deny"],
        help="NACL rule action (required for add_nacl_rule/remove_nacl_rule)")
    parser.add_argument("--cidr", type=str,
        help="CIDR block for the NACL rule (required for add_nacl_rule/remove_nacl_rule)")
    parser.add_argument("--egress", action="store_true",
        help="NACL rule applies to outbound traffic (default: inbound)")

    parser.add_argument("--no-ai", action="store_true",
        help="Skip AI narrative (useful for testing without Bedrock access)")

    args = parser.parse_args()

    # ── Step 1: Load the graph ─────────────────────────────────────────────
    if args.live:
        print("\n[Blast Radius] Pulling live infrastructure from AWS...")
        G = build_graph(region=args.region, profile=args.profile)
        if args.save or not args.sg:
            os.makedirs("snapshots", exist_ok=True)
            save_snapshot(G)
            if not args.sg:
                print("\n[✓] Snapshot saved. Run with --sg to simulate a change.")
                return
    else:
        print(f"\n[Blast Radius] Loading snapshot from {args.snapshot}...")
        G = load_snapshot(args.snapshot)

    # ── Step 2: Simulate the change ────────────────────────────────────────
    if not args.sg:
        print("\nNo --sg specified. Use --sg <id> --change <type> to simulate a change.")
        print("Available security groups in this graph:")
        for node_id, data in G.nodes(data=True):
            if data.get("type") == "SecurityGroup":
                print(f"  {node_id}  ({data.get('name', 'unnamed')})")
        print("Available network ACLs in this graph:")
        for node_id, data in G.nodes(data=True):
            if data.get("type") == "NetworkAcl":
                print(f"  {node_id}  ({data.get('name', 'unnamed')})")
        return

    if not args.change:
        print("Please specify --change (remove_rule | add_rule | delete_sg | add_nacl_rule | remove_nacl_rule)")
        return

    # Build the rule for add/remove operations
    rule = {}
    if args.change in ("remove_rule", "add_rule"):
        if not args.port or not args.source:
            print("--port and --source are required for add_rule / remove_rule")
            return
        rule = {
            "protocol": args.protocol,
            "from_port": args.port,
            "to_port": args.port,
            "sources": [args.source]
        }
    elif args.change in ("add_nacl_rule", "remove_nacl_rule"):
        if not args.port or not args.cidr or not args.action or args.rule_number is None:
            print("--rule-number, --action, --port and --cidr are required for add_nacl_rule / remove_nacl_rule")
            return
        rule = {
            "rule_number": args.rule_number,
            "action": args.action,
            "protocol": args.protocol,
            "from_port": args.port,
            "to_port": args.port,
            "cidr": args.cidr,
            "egress": args.egress
        }

    change = ProposedChange(
        change_type=args.change,
        sg_id=args.sg,
        rule=rule
    )

    print(f"\n[+] Simulating: {change.describe()}")
    report = simulate_change(G, change)

    # ── Step 3: Print the report ───────────────────────────────────────────
    print("\n" + "═" * 60)
    print(f"  BLAST RADIUS REPORT — {report.severity}")
    print("═" * 60)
    print(f"\nChange: {change.describe()}")
    print(f"\nDirectly affected ({len(report.directly_affected)} resources):")
    for r in report.directly_affected:
        name = G.nodes[r].get("name", r) if r in G.nodes else r
        rtype = G.nodes[r].get("type", "unknown") if r in G.nodes else "unknown"
        print(f"  → {name} ({rtype})")

    print(f"\nIndirectly affected ({len(report.indirectly_affected)} resources):")
    for r in report.indirectly_affected:
        name = G.nodes[r].get("name", r) if r in G.nodes else r
        rtype = G.nodes[r].get("type", "unknown") if r in G.nodes else "unknown"
        print(f"  ⟶  {name} ({rtype})")

    if report.severed_paths:
        print(f"\nSevered connections ({len(report.severed_paths)}):")
        for p in report.severed_paths:
            print(f"  ✗ {p['from_name']} → {p['to_name']}")

    if report.new_paths:
        print(f"\nNew access paths opened ({len(report.new_paths)}):")
        for p in report.new_paths:
            print(f"  ⚠ {p['from_name']} → {p['to_name']}")

    # ── Step 4: AI narrative ───────────────────────────────────────────────
    if not args.no_ai:
        print("\n[+] Generating AI narrative via Bedrock...")
        try:
            narrative = generate_narrative(report, region=args.region, profile=args.profile)
            print("\n" + "─" * 60)
            print("  AI ANALYSIS")
            print("─" * 60)
            print(f"\nSummary:\n{narrative.get('summary', '')}")
            print(f"\nImpact:\n{narrative.get('impact_analysis', '')}")
            print(f"\nSafer alternative:\n{narrative.get('safer_alternative', '')}")
            print(f"\nSeverity rationale:\n{narrative.get('risk_level_explanation', '')}")
        except Exception as e:
            print(f"\n[!] AI narrative failed (run with --no-ai to skip): {e}")

    print("\n" + "═" * 60)


if __name__ == "__main__":
    main()

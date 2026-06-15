"""
graph_builder.py — Layer 1: Live AWS introspection + graph construction

Connects to a real AWS account, pulls networking and compute resources,
and builds a directed dependency graph using NetworkX.

Node types: VPC, Subnet, SecurityGroup, NetworkAcl, EC2Instance, RDSInstance, LambdaFunction, Internet
Edge types: CONTAINS, ATTACHED_TO, REFERENCES (SG→SG or SG→Internet rules), PROTECTS (NetworkAcl→Subnet)

Also serializes the graph to JSON so the rest of the tool can run
from either a live pull or a saved snapshot.
"""

import json
import boto3
import networkx as nx
from datetime import datetime

# CIDRs that represent "anywhere on the internet" — modeled as a dedicated
# Internet node so public exposure shows up directly in the graph.
INTERNET_CIDRS = {
    "0.0.0.0/0": "Internet (IPv4)",
    "::/0": "Internet (IPv6)",
}

# NACL entries report protocols as IANA numbers (e.g. "6" for TCP). Normalize
# to the same protocol names security group rules use ("tcp", "udp", "-1" for
# all) so simulator.py can compare NACL and SG rules with the same logic.
NACL_PROTOCOL_NAMES = {
    "-1": "-1",
    "6": "tcp",
    "17": "udp",
    "1": "icmp",
    "58": "icmpv6",
}


def build_graph(region: str = "us-east-1", profile: str = None) -> nx.DiGraph:
    """
    Introspect a live AWS account and return a NetworkX directed graph.

    Uses your local AWS credentials (set via `aws configure` or env vars).
    Never touches credentials directly — Boto3 handles the credential chain.
    """
    session = boto3.Session(profile_name=profile, region_name=region)
    ec2 = session.client("ec2")

    G = nx.DiGraph()

    print(f"[+] Pulling resources from AWS ({region})...")

    # ── VPCs ──────────────────────────────────────────────────────────────
    vpcs = ec2.get_paginator("describe_vpcs").paginate().build_full_result()["Vpcs"]
    for vpc in vpcs:
        vpc_id = vpc["VpcId"]
        name = _get_tag(vpc, "Name") or vpc_id
        G.add_node(vpc_id,
            type="VPC",
            name=name,
            cidr=vpc["CidrBlock"],
            is_default=vpc.get("IsDefault", False)
        )
    print(f"    VPCs: {len(vpcs)}")

    # ── Subnets ───────────────────────────────────────────────────────────
    subnets = ec2.get_paginator("describe_subnets").paginate().build_full_result()["Subnets"]
    for subnet in subnets:
        subnet_id = subnet["SubnetId"]
        vpc_id = subnet["VpcId"]
        name = _get_tag(subnet, "Name") or subnet_id
        G.add_node(subnet_id,
            type="Subnet",
            name=name,
            cidr=subnet["CidrBlock"],
            az=subnet["AvailabilityZone"],
            public=subnet.get("MapPublicIpOnLaunch", False)
        )
        # Edge: VPC CONTAINS Subnet
        if vpc_id in G:
            G.add_edge(vpc_id, subnet_id, relationship="CONTAINS")
    print(f"    Subnets: {len(subnets)}")

    # ── Security Groups ───────────────────────────────────────────────────
    sgs = ec2.get_paginator("describe_security_groups").paginate().build_full_result()["SecurityGroups"]
    for sg in sgs:
        sg_id = sg["GroupId"]
        name = sg.get("GroupName", sg_id)
        vpc_id = sg.get("VpcId")

        # Flatten inbound rules into a serializable summary
        inbound = _flatten_rules(sg.get("IpPermissions", []))
        outbound = _flatten_rules(sg.get("IpPermissionsEgress", []))

        G.add_node(sg_id,
            type="SecurityGroup",
            name=name,
            vpc_id=vpc_id,
            inbound_rules=inbound,
            outbound_rules=outbound
        )

        # Edge: VPC CONTAINS SecurityGroup
        if vpc_id and vpc_id in G:
            G.add_edge(vpc_id, sg_id, relationship="CONTAINS")

        # Edges: SG REFERENCES other SGs (in rules), and SG REFERENCES Internet
        # for any rule that allows 0.0.0.0/0 or ::/0.
        for rule, direction in (
            [(r, "inbound") for r in sg.get("IpPermissions", [])] +
            [(r, "outbound") for r in sg.get("IpPermissionsEgress", [])]
        ):
            for pair in rule.get("UserIdGroupPairs", []):
                ref_sg_id = pair.get("GroupId")
                if ref_sg_id and ref_sg_id != sg_id:
                    G.add_edge(sg_id, ref_sg_id, relationship="REFERENCES", direction=direction)

            for ip_range in rule.get("IpRanges", []) + rule.get("Ipv6Ranges", []):
                cidr = ip_range.get("CidrIp") or ip_range.get("CidrIpv6")
                if cidr in INTERNET_CIDRS:
                    if cidr not in G:
                        G.add_node(cidr, type="Internet", name=INTERNET_CIDRS[cidr])
                    G.add_edge(sg_id, cidr, relationship="REFERENCES", direction=direction)
    print(f"    Security Groups: {len(sgs)}")

    # ── EC2 Instances ─────────────────────────────────────────────────────
    reservations = ec2.get_paginator("describe_instances").paginate().build_full_result()["Reservations"]
    instance_count = 0
    for res in reservations:
        for inst in res["Instances"]:
            instance_id = inst["InstanceId"]
            name = _get_tag(inst, "Name") or instance_id
            subnet_id = inst.get("SubnetId")
            vpc_id = inst.get("VpcId")
            state = inst["State"]["Name"]

            attached_sgs = [sg["GroupId"] for sg in inst.get("SecurityGroups", [])]

            G.add_node(instance_id,
                type="EC2Instance",
                name=name,
                state=state,
                instance_type=inst.get("InstanceType"),
                private_ip=inst.get("PrivateIpAddress"),
                public_ip=inst.get("PublicIpAddress"),
                subnet_id=subnet_id,
                vpc_id=vpc_id,
                attached_sgs=attached_sgs
            )

            # Edge: Subnet CONTAINS EC2Instance
            if subnet_id and subnet_id in G:
                G.add_edge(subnet_id, instance_id, relationship="CONTAINS")

            # Edge: EC2Instance ATTACHED_TO SecurityGroup
            for sg_id in attached_sgs:
                if sg_id in G:
                    G.add_edge(instance_id, sg_id, relationship="ATTACHED_TO")

            instance_count += 1
    print(f"    EC2 Instances: {instance_count}")

    # ── RDS Instances ─────────────────────────────────────────────────────
    rds = session.client("rds")
    db_instances = rds.get_paginator("describe_db_instances").paginate().build_full_result()["DBInstances"]
    for db in db_instances:
        db_id = db["DBInstanceIdentifier"]
        subnet_group = db.get("DBSubnetGroup", {})
        vpc_id = subnet_group.get("VpcId")
        subnet_ids = [s["SubnetIdentifier"] for s in subnet_group.get("Subnets", [])]
        attached_sgs = [
            sg["VpcSecurityGroupId"] for sg in db.get("VpcSecurityGroups", [])
            if sg.get("Status") == "active"
        ]

        G.add_node(db_id,
            type="RDSInstance",
            name=db_id,
            engine=db.get("Engine"),
            instance_class=db.get("DBInstanceClass"),
            vpc_id=vpc_id,
            subnet_ids=subnet_ids,
            attached_sgs=attached_sgs
        )

        # Edge: Subnet CONTAINS RDSInstance (one per subnet in its subnet group)
        for subnet_id in subnet_ids:
            if subnet_id in G:
                G.add_edge(subnet_id, db_id, relationship="CONTAINS")

        # Edge: RDSInstance ATTACHED_TO SecurityGroup
        for sg_id in attached_sgs:
            if sg_id in G:
                G.add_edge(db_id, sg_id, relationship="ATTACHED_TO")
    print(f"    RDS Instances: {len(db_instances)}")

    # ── Lambda Functions (VPC-attached only) ────────────────────────────────
    lambda_client = session.client("lambda")
    functions = lambda_client.get_paginator("list_functions").paginate().build_full_result()["Functions"]
    lambda_count = 0
    for fn in functions:
        vpc_config = fn.get("VpcConfig") or {}
        subnet_ids = vpc_config.get("SubnetIds", [])
        if not subnet_ids:
            # Only VPC-attached Lambdas participate in SG-based reachability
            continue

        fn_id = fn["FunctionArn"]
        attached_sgs = vpc_config.get("SecurityGroupIds", [])

        G.add_node(fn_id,
            type="LambdaFunction",
            name=fn["FunctionName"],
            runtime=fn.get("Runtime"),
            vpc_id=vpc_config.get("VpcId"),
            subnet_ids=subnet_ids,
            attached_sgs=attached_sgs
        )

        # Edge: Subnet CONTAINS LambdaFunction (one per configured subnet)
        for subnet_id in subnet_ids:
            if subnet_id in G:
                G.add_edge(subnet_id, fn_id, relationship="CONTAINS")

        # Edge: LambdaFunction ATTACHED_TO SecurityGroup
        for sg_id in attached_sgs:
            if sg_id in G:
                G.add_edge(fn_id, sg_id, relationship="ATTACHED_TO")

        lambda_count += 1
    print(f"    Lambda Functions (VPC-attached): {lambda_count}")

    # ── Network ACLs ─────────────────────────────────────────────────────
    nacls = ec2.get_paginator("describe_network_acls").paginate().build_full_result()["NetworkAcls"]
    for nacl in nacls:
        nacl_id = nacl["NetworkAclId"]
        vpc_id = nacl.get("VpcId")
        name = _get_tag(nacl, "Name") or nacl_id

        G.add_node(nacl_id,
            type="NetworkAcl",
            name=name,
            vpc_id=vpc_id,
            is_default=nacl.get("IsDefault", False),
            inbound_rules=_flatten_nacl_rules(nacl.get("Entries", []), egress=False),
            outbound_rules=_flatten_nacl_rules(nacl.get("Entries", []), egress=True)
        )

        # Edge: VPC CONTAINS NetworkAcl
        if vpc_id and vpc_id in G:
            G.add_edge(vpc_id, nacl_id, relationship="CONTAINS")

        # Edge: NetworkAcl PROTECTS Subnet (for each associated subnet)
        for assoc in nacl.get("Associations", []):
            subnet_id = assoc.get("SubnetId")
            if subnet_id and subnet_id in G:
                G.add_edge(nacl_id, subnet_id, relationship="PROTECTS")
    print(f"    Network ACLs: {len(nacls)}")
    print(f"[+] Graph built: {G.number_of_nodes()} nodes, {G.number_of_edges()} edges")

    return G


def graph_to_dict(G: nx.DiGraph) -> dict:
    """
    Serialize the graph to a plain dict (JSON-ready). This is the key design
    decision: Layers 2 and 3 read from this structure, not directly from AWS.
    So the tool works identically against a live pull or a saved snapshot,
    whether that snapshot lives on disk or in S3.
    """
    return {
        "metadata": {
            "captured_at": datetime.utcnow().isoformat() + "Z",
            "node_count": G.number_of_nodes(),
            "edge_count": G.number_of_edges()
        },
        "nodes": [
            {"id": node_id, **attrs}
            for node_id, attrs in G.nodes(data=True)
        ],
        "edges": [
            {"source": u, "target": v, **attrs}
            for u, v, attrs in G.edges(data=True)
        ]
    }


def graph_from_dict(data: dict) -> nx.DiGraph:
    """Build a graph from a dict produced by graph_to_dict()."""
    G = nx.DiGraph()
    for node in data["nodes"]:
        node = dict(node)
        node_id = node.pop("id")
        G.add_node(node_id, **node)
    for edge in data["edges"]:
        edge = dict(edge)
        source = edge.pop("source")
        target = edge.pop("target")
        G.add_edge(source, target, **edge)
    return G


def save_snapshot(G: nx.DiGraph, path: str = "snapshots/snapshot.json"):
    """Serialize the graph to a local JSON file (used by the CLI)."""
    with open(path, "w") as f:
        json.dump(graph_to_dict(G), f, indent=2, default=str)
    print(f"[+] Snapshot saved to {path}")


def load_snapshot(path: str = "snapshots/snapshot.json") -> nx.DiGraph:
    """
    Load a graph from a local JSON snapshot file (used by the CLI).
    Identical interface to build_graph() — this is what makes the repo
    runnable by anyone without AWS credentials.
    """
    with open(path) as f:
        data = json.load(f)

    G = graph_from_dict(data)
    print(f"[+] Snapshot loaded: {G.number_of_nodes()} nodes, {G.number_of_edges()} edges")
    print(f"    Captured at: {data['metadata']['captured_at']}")
    return G


# ── Helpers ───────────────────────────────────────────────────────────────

def _get_tag(resource: dict, key: str) -> str | None:
    """Pull a tag value by key from an AWS resource dict."""
    for tag in resource.get("Tags", []):
        if tag["Key"] == key:
            return tag["Value"]
    return None


def _flatten_nacl_rules(entries: list, egress: bool) -> list:
    """
    Normalize NetworkAcl entries for one direction (inbound or outbound)
    into a clean, serializable, rule-number-ordered list. AWS evaluates
    NACL rules in ascending rule_number order, first match wins — so the
    order is preserved deliberately for simulator.py.
    """
    flat = []
    for entry in entries:
        if entry.get("Egress", False) != egress:
            continue

        protocol = NACL_PROTOCOL_NAMES.get(entry.get("Protocol", "-1"), entry.get("Protocol", "-1"))
        port_range = entry.get("PortRange", {})

        flat.append({
            "rule_number": entry.get("RuleNumber"),
            "action": entry.get("RuleAction"),  # "allow" or "deny"
            "protocol": protocol,
            "from_port": port_range.get("From", 0),
            "to_port": port_range.get("To", 65535),
            "cidr": entry.get("CidrBlock") or entry.get("Ipv6CidrBlock")
        })

    flat.sort(key=lambda r: r["rule_number"])
    return flat


def _flatten_rules(rules: list) -> list:
    """
    Normalize IpPermissions into a clean, serializable list.
    AWS returns a deeply nested structure — we flatten it here
    so the rest of the codebase never has to deal with that mess.
    """
    flat = []
    for rule in rules:
        protocol = rule.get("IpProtocol", "-1")
        from_port = rule.get("FromPort", 0)
        to_port = rule.get("ToPort", 65535)

        sources = (
            [ip["CidrIp"] for ip in rule.get("IpRanges", [])] +
            [ip["CidrIpv6"] for ip in rule.get("Ipv6Ranges", [])] +
            [pair["GroupId"] for pair in rule.get("UserIdGroupPairs", [])]
        )

        flat.append({
            "protocol": protocol,
            "from_port": from_port,
            "to_port": to_port,
            "sources": sources
        })
    return flat

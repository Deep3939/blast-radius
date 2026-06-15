"""
simulator.py — Layer 2: Change simulation + blast radius computation

Takes a proposed change (currently: security group rule modifications),
applies it to an in-memory copy of the graph, and computes exactly
which resources are affected and how.

No AI here. This is pure deterministic graph traversal.
The LLM in Layer 3 reasons over the output of THIS file — not
over raw AWS config. That separation is what makes the AI layer
trustworthy rather than hallucinatory.
"""

import copy
import ipaddress
import networkx as nx
from dataclasses import dataclass, field


@dataclass
class ProposedChange:
    """
    Represents a single proposed change to a security group or network ACL.

    change_type: "add_rule" | "remove_rule" | "delete_sg" |
                  "add_nacl_rule" | "remove_nacl_rule"
    sg_id: the ID of the resource being modified — a security group
           (sg-...) for *_rule/delete_sg changes, or a network ACL
           (acl-...) for *_nacl_rule changes
    rule: the rule being added or removed.
        For add_rule/remove_rule: {protocol, from_port, to_port, sources}
        For add_nacl_rule/remove_nacl_rule: {rule_number, action
            ("allow"/"deny"), protocol, from_port, to_port, cidr, egress}
    """
    change_type: str
    sg_id: str
    rule: dict = field(default_factory=dict)

    def describe(self) -> str:
        """Human-readable description of the change."""
        if self.change_type == "remove_rule":
            rule = self.rule
            return (
                f"Remove inbound rule from {self.sg_id}: "
                f"protocol={rule.get('protocol')}, "
                f"ports={rule.get('from_port')}-{rule.get('to_port')}, "
                f"sources={rule.get('sources')}"
            )
        elif self.change_type == "add_rule":
            rule = self.rule
            return (
                f"Add inbound rule to {self.sg_id}: "
                f"protocol={rule.get('protocol')}, "
                f"ports={rule.get('from_port')}-{rule.get('to_port')}, "
                f"sources={rule.get('sources')}"
            )
        elif self.change_type == "delete_sg":
            return f"Delete security group {self.sg_id}"
        elif self.change_type in ("add_nacl_rule", "remove_nacl_rule"):
            rule = self.rule
            verb = "Add" if self.change_type == "add_nacl_rule" else "Remove"
            direction = "outbound" if rule.get("egress") else "inbound"
            return (
                f"{verb} {direction} NACL rule #{rule.get('rule_number')} on {self.sg_id}: "
                f"{rule.get('action')} {rule.get('protocol')} "
                f"ports={rule.get('from_port')}-{rule.get('to_port')} "
                f"cidr={rule.get('cidr')}"
            )
        return f"Unknown change to {self.sg_id}"


@dataclass
class BlastRadiusReport:
    """
    The output of the simulation. This is what gets handed to the AI layer.
    Everything here is computed from the graph — not inferred or guessed.
    """
    change: ProposedChange
    directly_affected: list[str]     # Resources that reference the changed SG
    indirectly_affected: list[str]   # Resources reachable via those resources
    severed_paths: list[dict]        # Specific A→B connections that break
    new_paths: list[dict]            # New A→B connections that open up
    severity: str                    # "LOW" | "MEDIUM" | "HIGH" | "CRITICAL"
    affected_node_details: list[dict] # Full node data for affected resources


def simulate_change(G: nx.DiGraph, change: ProposedChange) -> BlastRadiusReport:
    """
    Apply a proposed change to an in-memory copy of the graph
    and compute the blast radius.
    
    The original graph G is never modified.
    """
    # Work on a deep copy — never mutate the source graph
    G_after = copy.deepcopy(G)

    if change.change_type == "remove_rule":
        _apply_remove_rule(G_after, change)
    elif change.change_type == "add_rule":
        _apply_add_rule(G_after, change)
    elif change.change_type == "delete_sg":
        _apply_delete_sg(G_after, change)
    elif change.change_type == "add_nacl_rule":
        _apply_add_nacl_rule(G_after, change)
    elif change.change_type == "remove_nacl_rule":
        _apply_remove_nacl_rule(G_after, change)

    # Compute what changed between G and G_after
    if change.change_type in ("add_nacl_rule", "remove_nacl_rule"):
        directly_affected, indirectly_affected, severed_paths, new_paths = \
            _analyze_nacl_change(G, G_after, change)
    else:
        directly_affected = _find_directly_affected(G, change.sg_id)
        indirectly_affected = _find_indirectly_affected(G, directly_affected, change.sg_id)
        severed_paths, new_paths = _find_path_changes(G, G_after, change)

    # Determine severity based on what's affected
    severity = _compute_severity(directly_affected, indirectly_affected, severed_paths, new_paths, G)

    # Gather full details for affected nodes (for the AI layer)
    all_affected = set(directly_affected + indirectly_affected)
    affected_node_details = [
        {"id": node_id, **G.nodes[node_id]}
        for node_id in all_affected
        if node_id in G.nodes
    ]

    return BlastRadiusReport(
        change=change,
        directly_affected=directly_affected,
        indirectly_affected=indirectly_affected,
        severed_paths=severed_paths,
        new_paths=new_paths,
        severity=severity,
        affected_node_details=affected_node_details
    )


def _apply_remove_rule(G: nx.DiGraph, change: ProposedChange):
    """
    Remove a rule from a security group node in the graph.
    Also removes REFERENCES edges to other SGs if they were
    created by the rule being removed.
    """
    if change.sg_id not in G:
        return

    sg_data = G.nodes[change.sg_id]
    rule_to_remove = change.rule
    
    # Remove from inbound rules list
    current_rules = sg_data.get("inbound_rules", [])
    G.nodes[change.sg_id]["inbound_rules"] = [
        r for r in current_rules
        if not _rules_match(r, rule_to_remove)
    ]

    # Remove REFERENCES edges for any SG sources in the removed rule
    for source in rule_to_remove.get("sources", []):
        if source.startswith("sg-") and G.has_edge(change.sg_id, source):
            G.remove_edge(change.sg_id, source)


def _apply_add_rule(G: nx.DiGraph, change: ProposedChange):
    """Add a new rule to a security group node."""
    if change.sg_id not in G:
        return
    
    current_rules = G.nodes[change.sg_id].get("inbound_rules", [])
    current_rules.append(change.rule)
    G.nodes[change.sg_id]["inbound_rules"] = current_rules

    # Add REFERENCES edges for any SG sources in the new rule
    for source in change.rule.get("sources", []):
        if source.startswith("sg-") and source in G:
            G.add_edge(change.sg_id, source, relationship="REFERENCES", direction="inbound")


def _apply_delete_sg(G: nx.DiGraph, change: ProposedChange):
    """Remove a security group and all its edges from the graph."""
    if change.sg_id in G:
        G.remove_node(change.sg_id)


def _apply_add_nacl_rule(G: nx.DiGraph, change: ProposedChange):
    """Add a new entry to a network ACL's inbound or outbound rule list."""
    if change.sg_id not in G:
        return

    key = "outbound_rules" if change.rule.get("egress") else "inbound_rules"
    rules = G.nodes[change.sg_id].get(key, [])
    rules.append(change.rule)
    rules.sort(key=lambda r: r.get("rule_number", 32767))
    G.nodes[change.sg_id][key] = rules


def _apply_remove_nacl_rule(G: nx.DiGraph, change: ProposedChange):
    """Remove an entry from a network ACL's inbound or outbound rule list."""
    if change.sg_id not in G:
        return

    key = "outbound_rules" if change.rule.get("egress") else "inbound_rules"
    current_rules = G.nodes[change.sg_id].get(key, [])
    G.nodes[change.sg_id][key] = [
        r for r in current_rules
        if not _nacl_rules_match(r, change.rule)
    ]


def _nacl_rules_match(rule_a: dict, rule_b: dict) -> bool:
    """Check if two flattened NACL entries are equivalent."""
    return (
        rule_a.get("rule_number") == rule_b.get("rule_number") and
        rule_a.get("action") == rule_b.get("action") and
        rule_a.get("protocol") == rule_b.get("protocol") and
        rule_a.get("from_port") == rule_b.get("from_port") and
        rule_a.get("to_port") == rule_b.get("to_port") and
        rule_a.get("cidr") == rule_b.get("cidr")
    )


def _find_directly_affected(G: nx.DiGraph, sg_id: str) -> list[str]:
    """
    Find all resources that have a direct relationship with the changed SG.
    These are the nodes one hop away — typically EC2 instances attached to it,
    or other SGs that reference it in their rules.
    """
    affected = set()
    
    # Resources that reference this SG (edges pointing TO the SG)
    for predecessor in G.predecessors(sg_id):
        affected.add(predecessor)
    
    # Resources that this SG references (edges pointing FROM the SG)
    for successor in G.successors(sg_id):
        node_type = G.nodes[successor].get("type")
        if node_type in COMPUTE_TYPES or node_type == "SecurityGroup":
            affected.add(successor)

    affected.discard(sg_id)
    return list(affected)


def _find_indirectly_affected(G: nx.DiGraph, directly_affected: list[str], sg_id: str) -> list[str]:
    """
    Walk the graph outward from directly affected resources to find
    everything that could be impacted downstream.
    Uses BFS up to 3 hops — beyond that, impact is too speculative to claim.
    """
    visited = set(directly_affected) | {sg_id}
    indirectly = set()
    frontier = list(directly_affected)

    for _ in range(3):  # max 3 hops
        next_frontier = []
        for node_id in frontier:
            for neighbor in list(G.successors(node_id)) + list(G.predecessors(node_id)):
                if neighbor not in visited:
                    node_type = G.nodes[neighbor].get("type", "")
                    # Only count compute/security resources, not structural containers
                    if node_type in COMPUTE_TYPES or node_type == "SecurityGroup":
                        indirectly.add(neighbor)
                        visited.add(neighbor)
                        next_frontier.append(neighbor)
        frontier = next_frontier
        if not frontier:
            break

    return list(indirectly)


def _analyze_nacl_change(G: nx.DiGraph, G_after: nx.DiGraph, change: "ProposedChange") -> tuple[list[str], list[str], list[dict], list[dict]]:
    """
    Compute blast radius for a network ACL rule change.

    NACLs apply at the subnet boundary and affect every resource in every
    subnet associated with them — there's no per-resource ATTACHED_TO edge
    like there is for security groups. So:
      - directly_affected: the subnets the NACL protects
      - indirectly_affected: compute resources inside those subnets
      - severed/new paths: whether the specific CIDR/protocol/port in the
        changed rule is now allowed or denied for the whole subnet
    """
    nacl_id = change.sg_id
    if nacl_id not in G.nodes:
        return [], [], [], []

    subnets = [
        target for _, target, data in G.out_edges(nacl_id, data=True)
        if data.get("relationship") == "PROTECTS" and G.nodes[target].get("type") == "Subnet"
    ]

    indirectly = set()
    for subnet_id in subnets:
        for resource_id in G.successors(subnet_id):
            if G.nodes[resource_id].get("type") in COMPUTE_TYPES:
                indirectly.add(resource_id)

    severed, new_paths = _find_nacl_path_changes(G, G_after, change, subnets)
    return subnets, list(indirectly), severed, new_paths


def _find_nacl_path_changes(G: nx.DiGraph, G_after: nx.DiGraph, change: "ProposedChange", subnets: list[str]) -> tuple[list[dict], list[dict]]:
    """
    Determine whether the changed NACL rule flips access for its exact
    CIDR/protocol/port combination, for every compute resource in the
    NACL's associated subnets.

    A NACL's verdict for a given direction/CIDR/protocol/port is the same
    for every resource in its subnets, so it's computed once and then
    applied to each resource — mirroring _find_path_changes' rule-aware,
    non-generic approach for security groups.
    """
    severed = []
    new_paths = []

    rule = change.rule
    protocol = rule.get("protocol", "-1")
    from_port = rule.get("from_port", 0)
    to_port = rule.get("to_port", 65535)
    cidr = rule.get("cidr")
    direction = "outbound" if rule.get("egress") else "inbound"

    if not cidr:
        return severed, new_paths

    was_allowed = _nacl_allows(G, change.sg_id, direction, cidr, protocol, from_port, to_port)
    is_allowed = _nacl_allows(G_after, change.sg_id, direction, cidr, protocol, from_port, to_port)

    if was_allowed == is_allowed:
        return severed, new_paths

    from_name = "Internet" if cidr in INTERNET_SOURCES else cidr
    port_desc = f"{protocol}/{from_port}" if from_port == to_port else f"{protocol}/{from_port}-{to_port}"

    for subnet_id in subnets:
        for resource_id in G.successors(subnet_id):
            if G.nodes[resource_id].get("type") not in COMPUTE_TYPES:
                continue

            to_name = G.nodes[resource_id].get("name", resource_id)
            entry = {
                "from": cidr,
                "from_name": from_name,
                "to": resource_id,
                "to_name": to_name,
            }
            if was_allowed and not is_allowed:
                entry["reason"] = f"{direction.capitalize()} access on {port_desc} from {cidr} via {change.sg_id} no longer exists after this change"
                severed.append(entry)
            else:
                entry["reason"] = f"New {direction} access on {port_desc} from {cidr} via {change.sg_id} opens up after this change"
                new_paths.append(entry)

    return severed, new_paths


def _cidr_matches(rule_cidr: str | None, endpoint_cidr: str | None) -> bool:
    """
    Check whether endpoint_cidr falls within rule_cidr. Both are CIDR
    blocks (a single IP is treated as a /32 or /128 by ip_network).
    Mismatched IP versions never match.
    """
    if not rule_cidr or not endpoint_cidr:
        return False
    try:
        rule_net = ipaddress.ip_network(rule_cidr, strict=False)
        endpoint_net = ipaddress.ip_network(endpoint_cidr, strict=False)
    except ValueError:
        return rule_cidr == endpoint_cidr

    if rule_net.version != endpoint_net.version:
        return False
    return endpoint_net.subnet_of(rule_net)


def _nacl_rule_matches(rule: dict, cidr: str, protocol: str, from_port: int, to_port: int) -> bool:
    """An NACL entry matches if its protocol/port range AND CIDR cover the given values."""
    return _rule_matches(rule, protocol, from_port, to_port) and _cidr_matches(rule.get("cidr"), cidr)


def _nacl_allows(G: nx.DiGraph, nacl_id: str, direction: str, cidr: str,
                 protocol: str, from_port: int, to_port: int) -> bool:
    """
    Evaluate a network ACL's rules for the given direction in rule_number
    order — AWS uses first-match-wins semantics, defaulting to deny if
    nothing matches (the implicit "*" deny rule AWS always appends).
    """
    if nacl_id not in G.nodes:
        return False

    key = "outbound_rules" if direction == "outbound" else "inbound_rules"
    for rule in G.nodes[nacl_id].get(key, []):
        if _nacl_rule_matches(rule, cidr, protocol, from_port, to_port):
            return rule.get("action") == "allow"

    return False


# Sources that mean "anywhere on the internet" rather than a specific SG.
INTERNET_SOURCES = {"0.0.0.0/0", "::/0"}

# Node types that represent compute/data resources attached to security groups
# (as opposed to structural containers like VPC/Subnet). Any resource type that
# carries an `attached_sgs` list belongs here so it participates in blast-radius
# traversal and reachability checks the same way EC2 instances do.
COMPUTE_TYPES = {"EC2Instance", "RDSInstance", "LambdaFunction"}


def _rule_matches(rule: dict, protocol: str, from_port: int, to_port: int) -> bool:
    """
    Check whether an existing rule covers the given protocol/port range.
    "-1" means "all traffic" in AWS and matches everything.
    """
    rule_protocol = rule.get("protocol", "-1")
    if rule_protocol not in ("-1", protocol):
        return False

    rule_from = rule.get("from_port", 0)
    rule_to = rule.get("to_port", 65535)
    return not (to_port < rule_from or from_port > rule_to)


def _resolve_endpoints(G: nx.DiGraph, sources: list[str]) -> list[tuple[str, str]]:
    """
    Turn a rule's `sources` list into concrete endpoints to check reachability for.
    Each endpoint is (kind, id) where kind is "internet" or "instance".

    SG-id sources expand to every compute resource (EC2 instance, RDS instance,
    Lambda function) attached to that SG. Other CIDRs (e.g. specific on-prem
    ranges) aren't modeled as graph nodes and are skipped.
    """
    endpoints = []
    for source in sources:
        if source in INTERNET_SOURCES:
            endpoints.append(("internet", source))
        elif source.startswith("sg-"):
            for node_id, data in G.nodes(data=True):
                if data.get("type") in COMPUTE_TYPES and source in data.get("attached_sgs", []):
                    endpoints.append(("instance", node_id))
    return endpoints


def _sg_allows(G: nx.DiGraph, sg_id: str, endpoint_kind: str, endpoint_id: str,
               protocol: str, from_port: int, to_port: int) -> bool:
    """
    Check whether a single security group's inbound rules permit traffic from
    the given endpoint on the given protocol/port range.
    """
    if sg_id not in G.nodes:
        return False

    for rule in G.nodes[sg_id].get("inbound_rules", []):
        if not _rule_matches(rule, protocol, from_port, to_port):
            continue

        sources = rule.get("sources", [])
        if endpoint_kind == "internet":
            if endpoint_id in sources:
                return True
        else:  # instance
            instance_sgs = G.nodes.get(endpoint_id, {}).get("attached_sgs", [])
            if any(s in sources for s in instance_sgs):
                return True

    return False


def _is_reachable(G: nx.DiGraph, endpoint_kind: str, endpoint_id: str, target_instance: str,
                   protocol: str, from_port: int, to_port: int) -> bool:
    """
    Check whether the given endpoint can reach target_instance on protocol/port,
    via ANY of the security groups attached to target_instance.
    """
    if target_instance not in G.nodes:
        return False
    target_sgs = G.nodes[target_instance].get("attached_sgs", [])
    return any(
        _sg_allows(G, sg_id, endpoint_kind, endpoint_id, protocol, from_port, to_port)
        for sg_id in target_sgs
    )


def _find_path_changes(G: nx.DiGraph, G_after: nx.DiGraph, change: "ProposedChange") -> tuple[list[dict], list[dict]]:
    """
    Find specific access paths that are severed or newly opened by this change.

    Rather than generic graph reachability, this evaluates the EXACT
    protocol/port of the rule(s) being changed — so an unrelated rule on a
    different port can't mask (or fake) a real change in access. Sources of
    "0.0.0.0/0" / "::/0" are treated as the special "internet" endpoint, so
    public exposure changes are detected just like instance-to-instance ones.
    """
    severed = []
    new_paths = []

    # Targets: compute resources protected by the changed SG.
    targets = [
        n for n, data in G.nodes(data=True)
        if data.get("type") in COMPUTE_TYPES and change.sg_id in data.get("attached_sgs", [])
    ]
    if not targets:
        return severed, new_paths

    # Rules to evaluate: the single rule for add/remove, or every inbound
    # rule the SG had (since delete_sg removes all of them at once).
    if change.change_type == "delete_sg":
        rules = G.nodes.get(change.sg_id, {}).get("inbound_rules", [])
    else:
        rules = [change.rule]

    for rule in rules:
        protocol = rule.get("protocol", "-1")
        from_port = rule.get("from_port", 0)
        to_port = rule.get("to_port", 65535)

        for endpoint_kind, endpoint_id in _resolve_endpoints(G, rule.get("sources", [])):
            from_name = "Internet" if endpoint_kind == "internet" else G.nodes[endpoint_id].get("name", endpoint_id)

            for target_id in targets:
                was_reachable = _is_reachable(G, endpoint_kind, endpoint_id, target_id, protocol, from_port, to_port)
                is_reachable = _is_reachable(G_after, endpoint_kind, endpoint_id, target_id, protocol, from_port, to_port)

                to_name = G.nodes[target_id].get("name", target_id)
                port_desc = f"{protocol}/{from_port}" if from_port == to_port else f"{protocol}/{from_port}-{to_port}"

                if was_reachable and not is_reachable:
                    severed.append({
                        "from": endpoint_id,
                        "from_name": from_name,
                        "to": target_id,
                        "to_name": to_name,
                        "reason": f"Access on {port_desc} via {change.sg_id} no longer exists after this change"
                    })
                elif not was_reachable and is_reachable:
                    new_paths.append({
                        "from": endpoint_id,
                        "from_name": from_name,
                        "to": target_id,
                        "to_name": to_name,
                        "reason": f"New access on {port_desc} via {change.sg_id} opens up after this change"
                    })

    return severed, new_paths


def _compute_severity(
    directly_affected: list,
    indirectly_affected: list,
    severed_paths: list,
    new_paths: list,
    G: nx.DiGraph
) -> str:
    """
    Score severity based on what's affected.
    Deterministic — no AI involved.
    """
    total_affected = len(directly_affected) + len(indirectly_affected)

    # A new path from the public internet is always the most severe outcome,
    # regardless of how many resources are otherwise affected.
    if any(p["from"] in INTERNET_SOURCES for p in new_paths):
        return "CRITICAL"

    if severed_paths and total_affected > 5:
        return "CRITICAL"
    elif severed_paths and total_affected > 2:
        return "HIGH"
    elif total_affected > 3 or severed_paths:
        return "MEDIUM"
    else:
        return "LOW"


def _rules_match(rule_a: dict, rule_b: dict) -> bool:
    """
    Check if two flattened rules are equivalent.
    Used when removing a rule from the graph.
    """
    return (
        rule_a.get("protocol") == rule_b.get("protocol") and
        rule_a.get("from_port") == rule_b.get("from_port") and
        rule_a.get("to_port") == rule_b.get("to_port") and
        set(rule_a.get("sources", [])) == set(rule_b.get("sources", []))
    )

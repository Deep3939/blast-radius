"""
ai_narrator.py — Layer 3: AI reasoning over verified blast radius data

The LLM receives the structured, deterministic output from simulator.py
and does three things:
  1. Writes a human-readable impact narrative
  2. Explains the "why" behind each severed or new path
  3. Proposes a safer alternative to the proposed change

Critical design principle: the LLM cannot contradict the graph.
It reasons over facts, not raw config. Hallucination is constrained
because the graph traversal already did the truth-finding.
"""

import json
import boto3


def generate_narrative(report, region: str = "us-east-1", profile: str = None) -> dict:
    """
    Call Claude via Amazon Bedrock with the blast radius report
    and return a structured AI narrative.

    Returns a dict with:
        - summary: one-paragraph executive summary
        - impact_analysis: detailed breakdown of what breaks and why
        - safer_alternative: a concrete suggestion for a less risky change
        - risk_level_explanation: why this severity was assigned
    """
    session = boto3.Session(profile_name=profile, region_name=region)
    bedrock = session.client("bedrock-runtime", region_name=region)

    prompt = _build_prompt(report)

    response = bedrock.invoke_model(
        modelId="us.anthropic.claude-sonnet-4-6",
        contentType="application/json",
        accept="application/json",
        body=json.dumps({
            "anthropic_version": "bedrock-2023-05-31",
            "max_tokens": 1500,
            "messages": [{"role": "user", "content": prompt}]
        })
    )

    body = json.loads(response["body"].read())
    raw_text = body["content"][0]["text"]

    # Parse the structured JSON the prompt asks for
    try:
        # Strip markdown code fences if present
        clean = raw_text.strip()
        if clean.startswith("```"):
            clean = "\n".join(clean.split("\n")[1:-1])
        return json.loads(clean)
    except json.JSONDecodeError:
        # Graceful fallback — return raw text wrapped in structure
        return {
            "summary": raw_text,
            "impact_analysis": "",
            "safer_alternative": "",
            "risk_level_explanation": ""
        }


def _build_prompt(report) -> str:
    """
    Build the prompt for the AI layer.

    Key principle: give the LLM ONLY the verified graph output.
    It does not see raw AWS config. It does not guess what might be affected.
    It reasons over what the graph traversal already proved.
    """
    severed_desc = "\n".join([
        f"  - {p['from_name']} ({p['from']}) → {p['to_name']} ({p['to']}): {p['reason']}"
        for p in report.severed_paths
    ]) or "  None"

    new_paths_desc = "\n".join([
        f"  - {p['from_name']} ({p['from']}) → {p['to_name']} ({p['to']}): {p['reason']}"
        for p in report.new_paths
    ]) or "  None"

    directly_desc = "\n".join([
        f"  - {d['id']} (type: {d.get('type', 'unknown')}, name: {d.get('name', 'unnamed')})"
        for d in report.affected_node_details
        if d["id"] in report.directly_affected
    ]) or "  None"

    indirectly_desc = "\n".join([
        f"  - {d['id']} (type: {d.get('type', 'unknown')}, name: {d.get('name', 'unnamed')})"
        for d in report.affected_node_details
        if d["id"] in report.indirectly_affected
    ]) or "  None"

    return f"""You are a senior AWS cloud security and infrastructure engineer.
A graph-based blast radius analysis has been run against a real AWS account.
The analysis is deterministic and verified — you must not contradict or extend its findings.
Your job is to explain the findings clearly and suggest improvements.

PROPOSED CHANGE:
{report.change.describe()}

SEVERITY: {report.severity}

DIRECTLY AFFECTED RESOURCES (one hop from the changed security group):
{directly_desc}

INDIRECTLY AFFECTED RESOURCES (up to 3 hops away):
{indirectly_desc}

SEVERED NETWORK PATHS (connections that will break):
{severed_desc}

NEW NETWORK PATHS OPENED (new access that didn't exist before):
{new_paths_desc}

Based ONLY on the above verified data, respond with a JSON object (no markdown, no preamble) with exactly these four keys:

{{
  "summary": "A 2-3 sentence executive summary of the blast radius. Lead with the severity and the most important impact. Write for a VP of Engineering, not a security auditor.",
  "impact_analysis": "A clear explanation of what breaks, why, and what a customer or user would experience. Be specific about the severed paths and what services those instances likely support. 3-5 sentences.",
  "safer_alternative": "A concrete suggestion for achieving the same goal with less blast radius. For example: making the change in a maintenance window, scoping the rule change to fewer sources, or staging the change across one instance at a time. 2-3 sentences.",
  "risk_level_explanation": "A one sentence plain-English explanation of why this severity rating was assigned."
}}"""

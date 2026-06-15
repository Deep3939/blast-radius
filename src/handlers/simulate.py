"""
simulate.py — Lambda handler for the simulate path.

Invoked by API Gateway (HTTP API). Loads the latest graph snapshot from S3,
runs the deterministic Layer 2 simulation, optionally generates the Layer 3
AI narrative via Bedrock, and returns a JSON blast radius report.

Uses the Lambda execution role's permissions — no AWS profile, no
credentials in code.
"""

import json
import os
from dataclasses import asdict

import boto3

from graph_builder import graph_from_dict
from simulator import simulate_change, ProposedChange
from ai_narrator import generate_narrative

SNAPSHOT_BUCKET = os.environ["SNAPSHOT_BUCKET"]
SNAPSHOT_KEY = os.environ.get("SNAPSHOT_KEY", "snapshots/snapshot.json")
REGION = os.environ.get("AWS_REGION", "us-east-1")

CORS_HEADERS = {
    "Content-Type": "application/json",
    "Access-Control-Allow-Origin": "*",
}

VALID_CHANGE_TYPES = {"add_rule", "remove_rule", "delete_sg", "add_nacl_rule", "remove_nacl_rule"}


def lambda_handler(event, context):
    try:
        body = json.loads(event.get("body") or "{}")
    except json.JSONDecodeError:
        return _response(400, {"error": "Request body must be valid JSON"})

    sg_id = body.get("sg_id")
    change_type = body.get("change_type")
    rule = body.get("rule", {})

    if not sg_id or not isinstance(sg_id, str):
        return _response(400, {"error": "Missing or invalid 'sg_id'"})
    if change_type not in VALID_CHANGE_TYPES:
        return _response(400, {"error": f"'change_type' must be one of {sorted(VALID_CHANGE_TYPES)}"})
    if change_type in ("add_rule", "remove_rule", "add_nacl_rule", "remove_nacl_rule") and not isinstance(rule, dict):
        return _response(400, {"error": "'rule' must be an object for this change_type"})

    change = ProposedChange(change_type=change_type, sg_id=sg_id, rule=rule)

    s3 = boto3.client("s3")
    try:
        obj = s3.get_object(Bucket=SNAPSHOT_BUCKET, Key=SNAPSHOT_KEY)
    except s3.exceptions.NoSuchKey:
        return _response(503, {"error": "No snapshot available yet — try again after the next refresh"})

    data = json.loads(obj["Body"].read())
    G = graph_from_dict(data)

    if sg_id not in G:
        return _response(404, {"error": f"Resource '{sg_id}' not found in current snapshot"})

    report = simulate_change(G, change)

    result = asdict(report)

    if not body.get("skip_ai"):
        try:
            result["ai_narrative"] = generate_narrative(report, region=REGION)
        except Exception as e:
            result["ai_narrative"] = {"error": f"AI narrative unavailable: {e}"}

    return _response(200, result)


def _response(status: int, body: dict):
    return {
        "statusCode": status,
        "headers": CORS_HEADERS,
        "body": json.dumps(body, default=str),
    }

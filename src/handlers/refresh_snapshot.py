"""
refresh_snapshot.py — Lambda handler for the snapshot-refresh path.

Triggered on a schedule by EventBridge. Re-introspects the AWS account
(read-only) via graph_builder.build_graph() and writes the result as JSON
to the snapshot S3 bucket, where the simulate handler reads it from.

Uses the Lambda execution role's permissions — no AWS profile, no
credentials in code.
"""

import json
import os

import boto3

from graph_builder import build_graph, graph_to_dict

SNAPSHOT_BUCKET = os.environ["SNAPSHOT_BUCKET"]
SNAPSHOT_KEY = os.environ.get("SNAPSHOT_KEY", "snapshots/snapshot.json")
REGION = os.environ.get("AWS_REGION", "us-east-1")


def lambda_handler(event, context):
    G = build_graph(region=REGION)
    data = graph_to_dict(G)

    s3 = boto3.client("s3")
    s3.put_object(
        Bucket=SNAPSHOT_BUCKET,
        Key=SNAPSHOT_KEY,
        Body=json.dumps(data, default=str).encode("utf-8"),
        ContentType="application/json",
    )

    return {
        "node_count": G.number_of_nodes(),
        "edge_count": G.number_of_edges(),
        "snapshot": f"s3://{SNAPSHOT_BUCKET}/{SNAPSHOT_KEY}",
    }

r"""
Sanitized Least-Privilege OpenSearch Security Role Migration for GCP Checkpoints
==============================================================================

Safely extends `cloudguardian_backend_role` with minimal permissions for:
- `cloudguardian_gcp_checkpoints`
- `cloudguardian_gcp_processed_events`

Design & Security Guarantees:
- Never modifies `internal_users.yml`, password hashes, cluster permissions, or
  existing AWS/core index permissions.
- Uses OpenSearch TLS mutual auth (admin client cert paths provided via args/env,
  never hardcoded secrets or private key material).
- Does NOT grant `indices:admin/delete` or wildcard `*` index patterns.
- Idempotent: running multiple times does not duplicate permission blocks.

Usage (PowerShell from `backend/`):
  .\venv\Scripts\python.exe scripts\apply_gcp_opensearch_role.py --dry-run
  .\venv\Scripts\python.exe scripts\apply_gcp_opensearch_role.py --apply
"""

import argparse
import copy
import json
import os
from pathlib import Path
from typing import Any, Dict, List

from opensearchpy import OpenSearch

TARGET_ROLE = "cloudguardian_backend_role"
GCP_CHECKPOINT_PATTERNS = [
    "cloudguardian_gcp_checkpoints",
    "cloudguardian_gcp_processed_events",
]
GCP_CHECKPOINT_ALLOWED_ACTIONS = [
    "indices:data/read/*",
    "indices:data/write/*",
    "indices:admin/create",
    "indices:admin/get",
    "indices:admin/mappings/get",
    "indices:admin/mapping/put",
    "indices:admin/refresh",
    "indices:admin/refresh[s]",
]


def build_updated_role_payload(existing_role: Dict[str, Any]) -> Dict[str, Any]:
    """
    Build an updated role body preserving all existing `cluster_permissions`,
    `tenant_permissions`, and `index_permissions` while ensuring the narrow
    GCP checkpoint permission entry exists.
    """
    updated = copy.deepcopy(existing_role)
    perms: List[Dict[str, Any]] = updated.get("index_permissions") or []

    # Check if an exact dedicated GCP entry already exists
    for entry in perms:
        patterns = entry.get("index_patterns") or []
        if set(GCP_CHECKPOINT_PATTERNS).issubset(set(patterns)):
            entry["allowed_actions"] = sorted(
                set(entry.get("allowed_actions") or []).union(GCP_CHECKPOINT_ALLOWED_ACTIONS)
            )
            updated["index_permissions"] = perms
            return updated

    perms.append(
        {
            "index_patterns": list(GCP_CHECKPOINT_PATTERNS),
            "fls": [],
            "masked_fields": [],
            "allowed_actions": list(GCP_CHECKPOINT_ALLOWED_ACTIONS),
        }
    )
    updated["index_permissions"] = perms
    return updated


def main() -> None:
    parser = argparse.ArgumentParser(description="Least-privilege OpenSearch role update for GCP checkpoints")
    parser.add_argument("--host", default=os.environ.get("OPENSEARCH_HOST", "localhost"))
    parser.add_argument("--port", type=int, default=int(os.environ.get("OPENSEARCH_PORT", "9200")))
    parser.add_argument("--ca-certs", default=os.environ.get("OPENSEARCH_CA_CERTS", "../certs/opensearch/root-ca.pem"))
    parser.add_argument("--admin-cert", default=os.environ.get("OPENSEARCH_ADMIN_CERT", "../certs/opensearch/kirk.pem"))
    parser.add_argument("--admin-key", default=os.environ.get("OPENSEARCH_ADMIN_KEY", "../certs/opensearch/kirk-key.pem"))
    parser.add_argument("--backup-file", default="data/security_backup/cloudguardian_backend_role.backup.json")
    parser.add_argument("--apply", action="store_true", help="Apply update to OpenSearch Security API")
    parser.add_argument("--dry-run", action="store_true", help="Print planned update without writing")
    args = parser.parse_args()

    admin_client = OpenSearch(
        hosts=[{"host": args.host, "port": args.port}],
        use_ssl=True,
        verify_certs=True,
        ca_certs=args.ca_certs,
        client_cert=args.admin_cert,
        client_key=args.admin_key,
        timeout=10,
    )

    resp = admin_client.transport.perform_request("GET", f"/_plugins/_security/api/roles/{TARGET_ROLE}")
    current_role = resp[TARGET_ROLE]

    backup_path = Path(args.backup_file)
    backup_path.parent.mkdir(parents=True, exist_ok=True)
    if not backup_path.exists():
        backup_path.write_text(json.dumps(resp, indent=2), encoding="utf-8")

    # Strip read-only metadata keys before PUT
    role_body = {
        k: v
        for k, v in build_updated_role_payload(current_role).items()
        if k in {"cluster_permissions", "index_permissions", "tenant_permissions", "description"}
    }

    print("Planned index_permissions patterns:", [p["index_patterns"] for p in role_body["index_permissions"]])
    if args.dry_run or not args.apply:
        print("Dry-run only (pass --apply to commit). Proposed role JSON:")
        print(json.dumps(role_body, indent=2))
        return

    put_resp = admin_client.transport.perform_request(
        "PUT",
        f"/_plugins/_security/api/roles/{TARGET_ROLE}",
        body=role_body,
    )
    print("Role update response:", json.dumps(put_resp))


if __name__ == "__main__":
    main()

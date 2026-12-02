"""Read-only cloud inventory connectors.

These adapters only invoke provider list/describe/search APIs. They never create,
modify, delete, attach, detach, or rotate cloud resources. Credentials are
resolved by the official SDK default credential chains and never serialized.
"""
from __future__ import annotations
import os
from typing import Any

class ConnectorUnavailable(RuntimeError):
    pass

def _safe_error(exc: Exception) -> dict[str, str]:
    # Do not leak SDK request headers, access tokens, or credential material.
    return {"type": type(exc).__name__, "message": "Provider request failed; inspect local provider logs."}

def inventory_aws(*, session: Any = None, max_instances: int = 500) -> dict[str, Any]:
    """Collect AWS identity and EC2 instance metadata using read-only APIs."""
    try:
        import boto3
        session = session or boto3.Session()
        sts = session.client("sts")
        identity = sts.get_caller_identity()
        ec2 = session.client("ec2")
        paginator = ec2.get_paginator("describe_instances")
        instances = []
        for page in paginator.paginate():
            for reservation in page.get("Reservations", []):
                for item in reservation.get("Instances", []):
                    instances.append({
                        "id": item.get("InstanceId"), "state": (item.get("State") or {}).get("Name"),
                        "type": item.get("InstanceType"), "public_ip": item.get("PublicIpAddress"),
                        "private_ip": item.get("PrivateIpAddress"),
                        "security_groups": [g.get("GroupId") for g in item.get("SecurityGroups", [])],
                        "tags": {t.get("Key"): t.get("Value") for t in item.get("Tags", []) if t.get("Key")},
                    })
                    if len(instances) >= max(1, min(int(max_instances), 5000)):
                        break
                if len(instances) >= max(1, min(int(max_instances), 5000)):
                    break
            if len(instances) >= max(1, min(int(max_instances), 5000)):
                break
        iam_summary = {"users": [], "roles": [], "groups": [], "status": "not_queried"}
        try:
            iam = session.client("iam")
            detail = iam.get_account_authorization_details()
            iam_summary = {
                "status": "connected",
                "users": [{"name": x.get("UserName"), "arn": x.get("Arn"),
                           "attached_policies": [p.get("PolicyArn") for p in x.get("AttachedManagedPolicies", [])],
                           "inline_policy_names": list((x.get("UserPolicyList") or []))} for x in detail.get("UserDetailList", [])[:500]],
                "roles": [{"name": x.get("RoleName"), "arn": x.get("Arn"),
                           "trust_policy": x.get("AssumeRolePolicyDocument"),
                           "attached_policies": [p.get("PolicyArn") for p in x.get("AttachedManagedPolicies", [])],
                           "inline_policy_names": [p.get("PolicyName") for p in x.get("RolePolicyList", [])]}
                          for x in detail.get("RoleDetailList", [])[:500]],
                "groups": [{"name": x.get("GroupName"), "arn": x.get("Arn"),
                            "attached_policies": [p.get("PolicyArn") for p in x.get("AttachedManagedPolicies", [])]}
                           for x in detail.get("GroupDetailList", [])[:500]],
            }
        except Exception as iam_exc:
            iam_summary = {"status": "permission_denied_or_unavailable", "error": _safe_error(iam_exc)}
        return {"provider": "aws", "status": "connected", "read_only": True,
                "identity": {"account": identity.get("Account"), "arn": identity.get("Arn"),
                             "user_id": identity.get("UserId")},
                "instances": instances, "iam": iam_summary,
                "truncated": len(instances) >= max_instances,
                "api_calls": ["sts:GetCallerIdentity", "ec2:DescribeInstances",
                              "iam:GetAccountAuthorizationDetails"]}
    except ImportError as exc:
        raise ConnectorUnavailable("Install boto3 to enable AWS inventory") from exc
    except Exception as exc:
        return {"provider": "aws", "status": "error", "read_only": True, "error": _safe_error(exc)}

def inventory_azure(*, credential: Any = None, subscription_id: str | None = None,
                    client: Any = None, max_resources: int = 1000) -> dict[str, Any]:
    """Enumerate Azure Resource Manager resources; requires Reader-equivalent access."""
    subscription_id = subscription_id or os.getenv("AZURE_SUBSCRIPTION_ID", "").strip()
    if not subscription_id:
        return {"provider": "azure", "status": "not_configured", "read_only": True,
                "error": "AZURE_SUBSCRIPTION_ID is required"}
    try:
        if client is None:
            from azure.identity import DefaultAzureCredential
            from azure.mgmt.resource import ResourceManagementClient
            credential = credential or DefaultAzureCredential(exclude_interactive_browser_credential=True)
            client = ResourceManagementClient(credential, subscription_id)
        resources = []
        for item in client.resources.list():
            resources.append({"id": getattr(item, "id", None), "name": getattr(item, "name", None),
                              "type": getattr(item, "type", None), "location": getattr(item, "location", None),
                              "kind": getattr(item, "kind", None)})
            if len(resources) >= max(1, min(int(max_resources), 10000)):
                break
        role_assignments = {"status": "not_configured", "items": []}
        try:
            from azure.mgmt.authorization import AuthorizationManagementClient
            auth_client = AuthorizationManagementClient(credential, subscription_id)
            assignments = []
            for item in auth_client.role_assignments.list_for_subscription():
                assignments.append({"id": getattr(item, "id", None),
                    "principal_id": getattr(item, "principal_id", None),
                    "principal_type": getattr(item, "principal_type", None),
                    "role_definition_id": getattr(item, "role_definition_id", None),
                    "scope": getattr(item, "scope", None)})
                if len(assignments) >= 5000: break
            role_assignments = {"status": "connected", "items": assignments}
        except Exception as role_exc:
            role_assignments = {"status": "permission_denied_or_unavailable", "items": [],
                                "error": _safe_error(role_exc)}
        return {"provider": "azure", "status": "connected", "read_only": True,
                "subscription_id": subscription_id, "resources": resources,
                "role_assignments": role_assignments,
                "truncated": len(resources) >= max_resources,
                "api_calls": ["Microsoft.Resources/subscriptions/resources/read",
                              "Microsoft.Authorization/roleAssignments/read"]}
    except ImportError as exc:
        raise ConnectorUnavailable("Install azure-identity and azure-mgmt-resource to enable Azure inventory") from exc
    except Exception as exc:
        return {"provider": "azure", "status": "error", "read_only": True, "error": _safe_error(exc)}

def inventory_gcp(*, project_id: str | None = None, client: Any = None,
                  max_resources: int = 1000) -> dict[str, Any]:
    """Search GCP Cloud Asset Inventory for resources in one explicit project."""
    project_id = project_id or os.getenv("GOOGLE_CLOUD_PROJECT", "").strip()
    if not project_id:
        return {"provider": "gcp", "status": "not_configured", "read_only": True,
                "error": "GOOGLE_CLOUD_PROJECT is required"}
    try:
        if client is None:
            from google.cloud import asset_v1
            client = asset_v1.AssetServiceClient()
        scope = f"projects/{project_id}"
        request = {"scope": scope, "page_size": min(max(int(max_resources), 1), 500)}
        resources = []
        for item in client.search_all_resources(request=request):
            resources.append({"name": getattr(item, "name", None), "asset_type": getattr(item, "asset_type", None),
                              "location": getattr(item, "location", None), "project": project_id})
            if len(resources) >= max(1, min(int(max_resources), 10000)):
                break
        iam_policies = {"status": "not_available", "items": []}
        search_iam = getattr(client, "search_all_iam_policies", None)
        if callable(search_iam):
            try:
                policies = []
                for item in search_iam(request={"scope": scope}):
                    policies.append({"resource": getattr(item, "resource", None),
                                     "policy": str(getattr(item, "policy", ""))[:20000]})
                    if len(policies) >= 5000: break
                iam_policies = {"status": "connected", "items": policies}
            except Exception as iam_exc:
                iam_policies = {"status": "permission_denied_or_unavailable", "items": [],
                                "error": _safe_error(iam_exc)}
        return {"provider": "gcp", "status": "connected", "read_only": True,
                "project_id": project_id, "resources": resources, "iam_policies": iam_policies,
                "truncated": len(resources) >= max_resources,
                "api_calls": ["cloudasset.assets.searchAllResources",
                              "cloudasset.assets.searchAllIamPolicies"]}
    except ImportError as exc:
        raise ConnectorUnavailable("Install google-cloud-asset to enable GCP inventory") from exc
    except Exception as exc:
        return {"provider": "gcp", "status": "error", "read_only": True, "error": _safe_error(exc)}

def cloud_connector_status() -> dict[str, Any]:
    return {"connectors": [
        {"provider": "aws", "mode": "read_only_inventory", "credential_source": "boto3 default chain",
         "configured": bool(os.getenv("AWS_PROFILE") or os.getenv("AWS_ACCESS_KEY_ID") or os.getenv("AWS_WEB_IDENTITY_TOKEN_FILE"))},
        {"provider": "azure", "mode": "read_only_inventory", "credential_source": "DefaultAzureCredential",
         "configured": bool(os.getenv("AZURE_SUBSCRIPTION_ID"))},
        {"provider": "gcp", "mode": "read_only_inventory", "credential_source": "Application Default Credentials",
         "configured": bool(os.getenv("GOOGLE_CLOUD_PROJECT"))},
    ]}

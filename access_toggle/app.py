import json, boto3, os
from botocore.exceptions import ClientError

iam = boto3.client("iam")
TAG_KEY = "AccessAllowed"

def _tag_user(name, v): iam.tag_user(UserName=name, Tags=[{"Key": TAG_KEY, "Value": v}])
def _tag_role(name, v): iam.tag_role(RoleName=name, Tags=[{"Key": TAG_KEY, "Value": v}])

def handler(event, context):
    print("[DEBUG][EVENT]", json.dumps(event))
    body = event if isinstance(event, dict) else json.loads(event or "{}")
    ptype = body.get("principalType", "user").lower()
    principal = body.get("principal")
    action = body.get("action")  # enable|disable
    val = "true" if action == "enable" else "false"

    print(f"[DEBUG] principalType={ptype}, principal={principal}, action={action}, val={val}")

    if not principal:
        return {"ok": False, "error": "principal is required"}
    if ptype not in {"user", "role"}:
        return {"ok": False, "error": f"invalid principalType {ptype}"}

    try:
        if ptype == "user":
            iam.tag_user(UserName=principal, Tags=[{"Key": TAG_KEY, "Value": val}])
            tags = iam.list_user_tags(UserName=principal)
        else:
            iam.tag_role(RoleName=principal, Tags=[{"Key": TAG_KEY, "Value": val}])
            tags = iam.list_role_tags(RoleName=principal)

        print("[DEBUG] current tags:", tags)

        return {"ok": True, "principal": principal, "enabled": (val == "true"), "tags": tags.get("Tags")}
    except ClientError as e:
        code = e.response["Error"]["Code"]
        if code == "NoSuchEntity":
            print(f"[WARN] Principal {ptype}:{principal} not found")
            return {"ok": False, "error": "principal not found"}
        print("[ERROR] IAM tag operation failed:", e)
        return {"ok": False, "error": "iam tag operation failed", "code": code}
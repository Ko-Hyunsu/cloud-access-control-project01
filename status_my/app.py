import os
import json
import boto3
from boto3.dynamodb.conditions import Key

dynamodb = boto3.resource("dynamodb")
table_name = os.environ.get("GRANTS_TABLE", "AccessGrants")
table = dynamodb.Table(table_name)

def lambda_handler(event, context):
    try:
        claims = event.get("requestContext", {}).get("authorizer", {}).get("claims", {})

        # ✅ approvals_request 와 동일한 user_id 추출 로직
        user_id = (
            claims.get("sub")
            or claims.get("cognito:username")
            or claims.get("email")
        )

        if not user_id:
            return {
                "statusCode": 400,
                "body": json.dumps({"error": "No user_id in token"})
            }

        pk_value = f"USER#{user_id}"
        resp = table.query(KeyConditionExpression=Key("pk").eq(pk_value))
        items = resp.get("Items", [])

        requests, grants = [], []

        for item in items:
            sk = item.get("sk", "")
            base = {
                "status": item.get("status"),
                "reason": item.get("reason"),
                "created_at": item.get("created_at"),
                "updated_at": item.get("updated_at"),
                "requester_name": item.get("requester_name"),
                "target_account": item.get("target_account"),
            }

            if sk.startswith("REQUEST#"):
                req_id = sk.replace("REQUEST#", "")
                requests.append({
                    "id": req_id,
                    "request_id": req_id,
                    "grant_id": req_id,
                    "principal_arn": item.get("principal_arn"),
                    "requester_id": item.get("requester_id"),
                    "expires_at": item.get("expires_at"),
                    **base,
                })
            elif sk.startswith("GRANT#"):
                grant_id = sk.replace("GRANT#", "")
                activation = item.get("activation", {})  # ✅ activation 구조 꺼내오기
                grants.append({
                    "id": grant_id,
                    "grant_id": grant_id,
                    "request_id": grant_id,
                    "principal_arn": item.get("principal_arn"),
                    "requester_id": item.get("requester_id"),
                    "status": activation.get("status"),  # ACTIVE / EXPIRED / TERMINATED
                    "activated_at": activation.get("activated_at"),
                    "expires_at": activation.get("expires_at"),
                    "terminated_at": activation.get("terminated_at"),
                    "terminated_by": activation.get("terminated_by"),
                    **base,
                })

        body = {
            "user_id": user_id,
            "requests": sorted(requests, key=lambda r: r.get("created_at") or "", reverse=True),
            "grants": sorted(grants, key=lambda g: g.get("created_at") or "", reverse=True),
        }

        return {
            "statusCode": 200,
            "headers": {"Content-Type": "application/json"},
            "body": json.dumps(body, ensure_ascii=False)
        }

    except Exception as e:
        print("ERROR:", e)
        return {
            "statusCode": 500,
            "body": json.dumps({"error": str(e)})
        }

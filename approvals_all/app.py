import os
import json
import boto3
from boto3.dynamodb.conditions import Attr

TABLE_NAME = os.environ.get("GRANTS_TABLE", "AccessGrants")
dynamodb = boto3.resource("dynamodb")
table = dynamodb.Table(TABLE_NAME)

def resp(s, d):
    return {
        "statusCode": s,
        "headers": {"Content-Type": "application/json"},
        "body": json.dumps(d, ensure_ascii=False),
    }

def handler(event, context):
    try:
        # REQUEST# 아이템 스캔
        res = table.scan(
            FilterExpression=Attr("sk").begins_with("REQUEST#")
        )
        items = res.get("Items", [])

        grants = []
        for item in items:
            grant_id = item.get("sk", "").replace("REQUEST#", "")
            user_id = item.get("pk", "").replace("USER#", "")

            # GRANT# 아이템 조회
            grant_item = table.get_item(
                Key={"pk": f"USER#{user_id}", "sk": f"GRANT#{grant_id}"}
            ).get("Item", {})

            activation = grant_item.get("activation", {})

            # ✅ 상태 결정 로직 (activation.status 우선)
            status_val = grant_item.get("status")
            if status_val:
                status = status_val   # ACTIVE / EXPIRED / TERMINATED
            else:
                status = item.get("status", "UNKNOWN")  # APPROVED / REJECTED 등

            grants.append({
                "user_id": user_id,
                "grant_id": grant_id,
                "status": status,
                "reason": item.get("reason"),
                "requester_id": item.get("requester_id"),
                "requester_name": item.get("requester_name"),
                "target_account": item.get("target_account"),
                "principal_arn": item.get("principal_arn"),
                "created_at": item.get("created_at"),
                "activated_at": activation.get("activated_at"),
                "expires_at": activation.get("expires_at"),
                "terminated_at": activation.get("terminated_at"),
                "terminated_by": activation.get("terminated_by"),
            })

        return resp(200, {"grants": grants})

    except Exception as e:
        return resp(500, {"error": str(e)})

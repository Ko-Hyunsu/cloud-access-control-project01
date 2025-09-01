import json, os, boto3

def resp(s, d):
    return {
        "statusCode": s,
        "headers": {"Content-Type": "application/json"},
        "body": json.dumps(d, ensure_ascii=False),
    }

TABLE_NAME = os.environ.get("GRANTS_TABLE") or "AccessGrants"
table = boto3.resource("dynamodb").Table(TABLE_NAME)

def handler(event, context):
    grant_id = event.get("pathParameters", {}).get("id")
    qs = event.get("queryStringParameters") or {}
    user_id = qs.get("user_id") if isinstance(qs, dict) else None

    if not grant_id:
        return resp(400, {"error": "path param {id} (grant_id) required"})
    if not user_id:
        return resp(400, {"error": "query param user_id is required"})

    pk, sk = f"USER#{user_id}", f"GRANT#{grant_id}"
    res = table.get_item(Key={"pk": pk, "sk": sk})
    item = res.get("Item")
    if not item:
        return resp(404, {"error": "not found", "grant_id": grant_id, "user_id": user_id})
    return resp(200, {"ok": True, "item": item})
import json

def handler(event, context):
    # body 파싱 (비어 있으면 빈 dict)
    try:
        body = json.loads(event.get("body") or "{}")
    except json.JSONDecodeError:
        return resp(400, {"error": "invalid json"})

    risk = (body.get("risk_level") or "low").lower()

    # 간단한 로직 예시
    challenge_type = "otp"
    if risk == "high":
        challenge_type = "webauthn"
    elif risk == "mid":
        challenge_type = "sms"

    data = {
        "ok": True,
        "risk_level": risk,
        "challenge_type": challenge_type,
        "message": "challenge initialized"
    }
    return resp(200, data)

def resp(status, data):
    return {
        "statusCode": status,
        "headers": {"Content-Type": "application/json"},
        "body": json.dumps(data, ensure_ascii=False),
    }
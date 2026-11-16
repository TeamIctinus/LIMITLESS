from fastapi import FastAPI
from pydantic import BaseModel
from datetime import datetime, timezone
import json
import uuid

from policy_engine import evaluate_policy


app = FastAPI()


class SecurityRequest(BaseModel):
    action: str
    target: str


def log_event(request, result):
    event = {
        "request_id": str(uuid.uuid4()),
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "action": request.action,
        "target": request.target,
        "decision": result["decision"],
        "risk": result["risk"],
        "resource_type": result["resource_type"],
        "reason": result["reason"],
    }

    with open("security_events.jsonl", "a", encoding="utf-8") as file:
        file.write(json.dumps(event) + "\n")


@app.post("/check")
def check_request(request: SecurityRequest):

    result = evaluate_policy(
        request.action,
        request.target,
    )

    log_event(request, result)

    return result
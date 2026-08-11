from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse
import httpx
from pii_engine import PIIRedactor
from injection_detector import InjectionDetector

app = FastAPI(title="Prompt Injection Proxy & PII Interceptor")

detector = InjectionDetector()
redactor = PIIRedactor()

# Set to True to test locally without an API key
MOCK_MODE = True
TARGET_LLM_URL = "https://api.openai.com/v1/chat/completions"

@app.post("/v1/chat/completions")
async def proxy_chat(request: Request):
    body = await request.json()
    
    # 1. Inspect inbound messages for injection
    messages = body.get("messages", [])
    for msg in messages:
        if msg.get("role") == "user":
            content = msg.get("content", "")
            result = detector.evaluate_risk(content)
            if result["blocked"]:
                raise HTTPException(
                    status_code=400,
                    detail={
                        "error": "Prompt injection threat detected",
                        "triggers": result["triggers"]
                    }
                )

    # 2. Upstream LLM Call (or local mock for testing)
    if MOCK_MODE:
        resp_data = {
            "id": "chatcmpl-mock123",
            "object": "chat.completion",
            "choices": [
                {
                    "message": {
                        "role": "assistant",
                        "content": "A proxy server acts as a gateway between a user and the internet. Contact support at admin@example.com or card 4111-2222-3333-4444."
                    }
                }
            ]
        }
        status_code = 200
    else:
        headers = dict(request.headers)
        headers.pop("host", None)

        async with httpx.AsyncClient() as client:
            try:
                llm_response = await client.post(
                    TARGET_LLM_URL,
                    json=body,
                    headers=headers,
                    timeout=30.0
                )
                resp_data = llm_response.json()
                status_code = llm_response.status_code
            except Exception as exc:
                raise HTTPException(status_code=502, detail=f"LLM Upstream error: {str(exc)}")

    # 3. Intercept & redact outbound response for PII
    if "choices" in resp_data:
        for choice in resp_data["choices"]:
            out_content = choice.get("message", {}).get("content", "")
            if out_content:
                clean_content, detections = redactor.inspect_and_redact(out_content)
                choice["message"]["content"] = clean_content
                if detections:
                    resp_data["pii_interceptor_meta"] = {"redactions": detections}

    return JSONResponse(content=resp_data, status_code=status_code)
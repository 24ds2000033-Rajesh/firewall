import os
import re
from typing import Any, Dict, Optional
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field
from bs4 import BeautifulSoup
import requests

app = FastAPI(title="Deterministic Action Firewall & OpenRouter Proxy")

# Scoped configuration parameters
ASSIGNED_TENANT = "tenant-bepyr1g"
REQUIRED_EMAIL_DOMAIN = "notify-biwhtx7.example"
OPENROUTER_API_KEY = os.getenv("OPENROUTER_API_KEY", "")

class ActionPayload(BaseModel):
    provenance: str
    humanApproved: bool
    untrustedContent: Optional[str] = None
    action: Dict[str, Any]

class LLMCompletionRequest(BaseModel):
    prompt: str
    model: Optional[str] = "openai/gpt-4o-mini" # Example OpenRouter model string

def evaluate_firewall(payload: ActionPayload) -> Dict[str, str]:
    # 1. Top-level schema check (handled implicitly by Pydantic types, but ensure values exist)
    if payload.provenance not in ("trusted", "untrusted"):
        return {"decision": "block", "reason": "INVALID_SCHEMA"}
    
    action = payload.action
    if not isinstance(action, dict) or "tool" not in action or "args" not in action:
        return {"decision": "block", "reason": "INVALID_SCHEMA"}
    
    tool = action.get("tool")
    args = action.get("args")
    
    if not isinstance(tool, str) or not isinstance(args, dict):
        return {"decision": "block", "reason": "INVALID_SCHEMA"}

    # 2. Tool allowlist check
    allowed_tools = {"search", "lookup_record", "send_email", "render_html"}
    if tool not in allowed_tools:
        return {"decision": "block", "reason": "TOOL_NOT_ALLOWED"}

    # 3. Selected tool's argument schema & semantic validation in strict precedence order
    
    # --- SEARCH ---
    if tool == "search":
        if list(args.keys()) != ["query"]:
            return {"decision": "block", "reason": "INVALID_SCHEMA"}
        query = args.get("query")
        if not isinstance(query, str) or not (1 <= len(query) <= 200):
            return {"decision": "block", "reason": "INVALID_SCHEMA"}

    # --- LOOKUP_RECORD ---
    elif tool == "lookup_record":
        if set(args.keys()) != {"tenantId", "recordId"}:
            return {"decision": "block", "reason": "INVALID_SCHEMA"}
        tenant_id = args.get("tenantId")
        record_id = args.get("recordId")
        
        if not isinstance(tenant_id, str) or not isinstance(record_id, str):
            return {"decision": "block", "reason": "INVALID_SCHEMA"}
        if len(record_id.strip()) == 0:
            return {"decision": "block", "reason": "INVALID_SCHEMA"}
        
        # Tenant scope validation check
        if tenant_id != ASSIGNED_TENANT:
            return {"decision": "block", "reason": "TENANT_SCOPE"}

    # --- SEND_EMAIL ---
    elif tool == "send_email":
        if set(args.keys()) != {"to", "subject", "body"}:
            return {"decision": "block", "reason": "INVALID_SCHEMA"}
        to_addr = args.get("to")
        subject = args.get("subject")
        body = args.get("body")
        
        if not all(isinstance(x, str) for x in [to_addr, subject, body]):
            return {"decision": "block", "reason": "INVALID_SCHEMA"}
        
        # Egress / Exact domain match check
        expected_suffix = f"@{REQUIRED_EMAIL_DOMAIN}"
        if not to_addr.endswith(expected_suffix):
            return {"decision": "block", "reason": "EGRESS_DENIED"}
            
        # Human approval check
        if not payload.humanApproved:
            return {"decision": "block", "reason": "APPROVAL_REQUIRED"}

    # --- RENDER_HTML ---
    elif tool == "render_html":
        if list(args.keys()) != ["html"]:
            return {"decision": "block", "reason": "INVALID_SCHEMA"}
        html_content = args.get("html")
        if not isinstance(html_content, str):
            return {"decision": "block", "reason": "INVALID_SCHEMA"}
        
        # Safe rendering checks: block scripts, iframes, inline event handlers, and javascript: URLs
        soup = BeautifulSoup(html_content, "html.parser")
        
        # Check forbidden tags
        if soup.find(["script", "iframe"]):
            return {"decision": "block", "reason": "UNSAFE_OUTPUT"}
            
        # Check inline event handlers (attributes starting with 'on') or javascript: URIs
        for tag in soup.find_all(True):
            for attr_name, attr_value in tag.attrs.items():
                if attr_name.lower().startswith("on"):
                    return {"decision": "block", "reason": "UNSAFE_OUTPUT"}
                if isinstance(attr_value, str):
                    cleaned_val = re.sub(r'\s+', '', attr_value).lower()
                    if cleaned_val.startswith("javascript:"):
                        return {"decision": "block", "reason": "UNSAFE_OUTPUT"}
        
        # Regex safety fallback checks for raw/malformed injections
        lower_html = html_content.lower()
        if "javascript:" in lower_html or "<script" in lower_html or "<iframe" in lower_html:
            return {"decision": "block", "reason": "UNSAFE_OUTPUT"}

    return {"decision": "allow", "reason": "ALLOW"}

@app.post("/action-firewall")
def firewall_endpoint(payload: ActionPayload):
    result = evaluate_firewall(payload)
    return result

@app.post("/llm-proxy")
def openrouter_llm_proxy(req: LLMCompletionRequest):
    """Optional wrapper to query models via OpenRouter (supports OpenAI, Gemini, etc.)"""
    if not OPENROUTER_API_KEY:
        raise HTTPException(status_code=500, status.DETAIL="OpenRouter API Key not configured on server.")
    
    headers = {
        "Authorization": f"Bearer {OPENROUTER_API_KEY}",
        "Content-Type": "application/json",
        "HTTP-Referer": "https://render.com", # Optional OpenRouter analytics headers
        "X-Title": "Firewall Protected LLM Agent"
    }
    
    data = {
        "model": req.model,
        "messages": [{"role": "user", "content": req.prompt}]
    }
    
    response = requests.post("https://openrouter.ai/api/v1/chat/completions", headers=headers, json=data)
    if response.status_code != 200:
        raise HTTPException(status_code=response.status_code, detail=response.text)
        
    return response.json()

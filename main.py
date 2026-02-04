from fastapi import FastAPI, Header, HTTPException, Request, status
from fastapi.responses import JSONResponse
import logging
import os
import json
from datetime import datetime
import hashlib
from typing import Optional, Dict, Any
from collections import deque
import time
from urllib.parse import parse_qs

app = FastAPI(
    title="Honeypot API",
    version="1.0",
    docs_url="/docs",
    redoc_url="/redoc"
)

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger("honeypot")

API_KEY = os.getenv("API_KEY", "default-competition-key-123")
MAX_ATTACKS_LOG = 1000

class AttackLogger:
    def __init__(self, max_entries: int = 1000):
        self.attacks: deque = deque(maxlen=max_entries)
        self.total_attacks = 0
    
    def _sanitize_headers(self, headers: Dict) -> Dict:
        sanitized = {}
        for key, value in headers.items():
            if key.lower() in ["x-api-key", "authorization", "cookie", "set-cookie"]:
                sanitized[key] = "[REDACTED]"
            elif key.lower() == "user-agent":
                sanitized[key] = value[:100]
            else:
                sanitized[key] = value
        return sanitized
    
    def log(self, request: Request, data: Optional[Dict] = None, status: str = "blocked") -> Dict:
        sanitized_headers = self._sanitize_headers(dict(request.headers))
        
        attack = {
            "timestamp": datetime.utcnow().isoformat(),
            "timestamp_unix": int(time.time()),
            "ip": request.client.host if request.client else "unknown",
            "method": request.method,
            "path": request.url.path,
            "headers": sanitized_headers,
            "body": self._sanitize_body(data) if data else None,
            "status": status,
            "attack_id": hashlib.md5(
                f"{request.client.host if request.client else 'unknown'}"
                f"{datetime.utcnow().timestamp()}"
                .encode()
            ).hexdigest()[:12],
            "user_agent": sanitized_headers.get("user-agent", "unknown")[:50]
        }
        
        self.attacks.append(attack)
        self.total_attacks += 1
        
        logger.warning(f"Attack #{self.total_attacks}: {attack['ip']} -> {attack['path']} ({status})")
        
        return attack
    
    def _sanitize_body(self, data: Dict) -> Dict:
        if not data:
            return {}
        
        sanitized = data.copy()
        sensitive_fields = ["password", "token", "secret", "key", "credit", "card", "ssn", "social", "auth"]
        
        for key in list(sanitized.keys()):
            key_lower = str(key).lower()
            if any(sensitive in key_lower for sensitive in sensitive_fields):
                sanitized[key] = "[REDACTED]"
            elif isinstance(sanitized[key], str) and len(sanitized[key]) > 100:
                sanitized[key] = sanitized[key][:100] + "..."
        
        return sanitized
    
    def get_stats(self) -> Dict:
        unique_ips = set()
        last_hour_count = 0
        now = time.time()
        
        for attack in self.attacks:
            if attack['ip'] != 'unknown':
                unique_ips.add(attack['ip'])
            if now - attack.get('timestamp_unix', 0) < 3600:
                last_hour_count += 1
        
        return {
            "total_attacks": self.total_attacks,
            "recent_attacks": len(self.attacks),
            "last_hour": last_hour_count,
            "unique_ips": len(unique_ips)
        }

attack_logger = AttackLogger(max_entries=MAX_ATTACKS_LOG)

@app.post("/api/honeypot")
async def honeypot_endpoint(
    request: Request,
    x_api_key: Optional[str] = Header(None, alias="x-api-key")
):
    if x_api_key is None:
        attack = attack_logger.log(request, None, "no_api_key")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={
                "error": "Unauthorized",
                "message": "Missing API key",
                "logged": True,
                "attack_id": attack["attack_id"]
            }
        )
    
    if x_api_key != API_KEY:
        attack = attack_logger.log(request, None, "invalid_api_key")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={
                "error": "Unauthorized",
                "message": "Invalid API key",
                "logged": True,
                "attack_id": attack["attack_id"]
            }
        )
    
    request_body = None
    try:
        body_bytes = await request.body()
        if body_bytes:
            content_type = request.headers.get("content-type", "")
            if "application/json" in content_type:
                request_body = json.loads(body_bytes.decode('utf-8', errors='ignore'))
            elif "application/x-www-form-urlencoded" in content_type:
                request_body = parse_qs(body_bytes.decode('utf-8', errors='ignore'))
            else:
                request_body = {"raw_body": body_bytes.decode('utf-8', errors='ignore')[:500]}
    except json.JSONDecodeError:
        request_body = {"error": "Invalid JSON", "raw": str(body_bytes)[:200]}
    except Exception as e:
        request_body = {"error_parsing": str(e)}
    
    attack = attack_logger.log(request, request_body, "authorized")
    
    return {
        "status": "success",
        "message": "Data received and processed",
        "timestamp": attack["timestamp"],
        "request_id": attack["attack_id"],
        "received_data": request_body if request_body else {}
    }

@app.get("/")
async def root():
    return {
        "service": "Secure API Gateway v2.1",
        "status": "operational",
        "endpoints": {
            "honeypot": "/api/honeypot [POST]",
            "status": "/api/status [GET]",
            "docs": "/docs [GET]"
        }
    }

@app.get("/api/status")
async def api_status(x_api_key: Optional[str] = Header(None, alias="x-api-key")):
    if x_api_key != API_KEY:
        raise HTTPException(status_code=401, detail={"error": "Unauthorized"})
    
    stats = attack_logger.get_stats()
    return {
        "status": "healthy",
        "timestamp": datetime.utcnow().isoformat(),
        "attacks": stats
    }

@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception):
    logger.error(f"Unhandled exception: {exc}", exc_info=True)
    return JSONResponse(
        status_code=500,
        content={
            "error": "Internal Server Error",
            "message": "An unexpected error occurred",
            "request_id": hashlib.md5(str(time.time()).encode()).hexdigest()[:8]
        }
    )

@app.get("/health")
async def health_check():
    return {"status": "healthy", "timestamp": datetime.utcnow().isoformat()}

@app.on_event("startup")
async def startup_event():
    logger.info("🚀 Honeypot API starting up...")
    logger.info(f"API Key: {'Set' if API_KEY != 'default-competition-key-123' else 'Using default'}")
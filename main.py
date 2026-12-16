import os
import datetime
import ipaddress
import logging
from pathlib import Path
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, PlainTextResponse, Response
from pydantic import BaseModel, Field
import uvicorn

import checker

# Cryptography imports for dynamic self-signed certificate generation
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa

BASE_DIR = Path(__file__).resolve().parent
TEMPLATES_DIR = BASE_DIR / "templates"
INDEX_HTML_PATH = TEMPLATES_DIR / "index.html"
CERT_FILE = BASE_DIR / "cert.pem"
KEY_FILE = BASE_DIR / "key.pem"

app = FastAPI(
    title="CyberGuard - Password Security Suite",
    description="Production-ready Password Security Analyzer and Generator",
    version="2.1.0"
)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
)
logger = logging.getLogger("cyberguard")

usage_stats = {
    "passwords_checked": 0,
    "passwords_generated": 0,
    "started_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
}


@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    if request.url.path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-store"
    return response


def ensure_ssl_certificates():
    """Generates local development SSL certificates if mkcert or cert files are missing."""
    if CERT_FILE.exists() and KEY_FILE.exists():
        return

    print("[*] Generating development SSL certificate for HTTPS...")
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    
    subject = issuer = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, "localhost"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "CyberGuard Security Engine"),
    ])
    
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(days=365))
        .add_extension(
            x509.SubjectAlternativeName([
                x509.DNSName("localhost"),
                x509.IPAddress(ipaddress.IPv4Address("127.0.0.1")),
            ]),
            critical=False,
        )
        .sign(private_key, hashes.SHA256())
    )

    with open(KEY_FILE, "wb") as f:
        f.write(private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption()
        ))

    with open(CERT_FILE, "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))


class CheckPasswordRequest(BaseModel):
    password: str = Field(default="", max_length=256, description="Password string to analyze")


class GeneratePasswordRequest(BaseModel):
    length: int = Field(default=16, ge=6, le=64)
    upper: bool = Field(default=True)
    lower: bool = Field(default=True)
    digits: bool = Field(default=True)
    symbols: bool = Field(default=True)


@app.get("/", response_class=HTMLResponse)
async def serve_index():
    if not INDEX_HTML_PATH.exists():
        raise HTTPException(status_code=404, detail="Frontend template not found")
    with open(INDEX_HTML_PATH, "r", encoding="utf-8") as f:
        return f.read()


# SEO Routes for Google Search Crawler (Googlebot)
@app.get("/robots.txt", response_class=PlainTextResponse)
async def serve_robots():
    return """User-agent: *
Allow: /
Sitemap: /sitemap.xml
"""


@app.get("/sitemap.xml")
async def serve_sitemap():
    content = """<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <url>
    <loc>https://cyberguard.onrender.com/</loc>
    <changefreq>daily</changefreq>
    <priority>1.0</priority>
  </url>
</urlset>"""
    return Response(content=content, media_type="application/xml")


@app.post("/api/check")
async def check_password(req: CheckPasswordRequest):
    result = checker.evaluate_password_strength(req.password)
    if req.password:
        usage_stats["passwords_checked"] += 1
        logger.info(
            "Password checked | length=%d level=%s score=%s | total_checked=%d",
            len(req.password),
            result.get("level"),
            result.get("score"),
            usage_stats["passwords_checked"],
        )
    return result


@app.post("/api/generate")
async def generate_password(req: GeneratePasswordRequest):
    pwd = checker.generate_secure_password(
        length=req.length,
        include_upper=req.upper,
        include_lower=req.lower,
        include_digits=req.digits,
        include_symbols=req.symbols
    )
    analysis = checker.evaluate_password_strength(pwd)
    usage_stats["passwords_generated"] += 1
    logger.info(
        "Password generated | length=%d level=%s score=%s | total_generated=%d",
        len(pwd),
        analysis.get("level"),
        analysis.get("score"),
        usage_stats["passwords_generated"],
    )
    return {
        "password": pwd,
        "analysis": analysis
    }


@app.get("/api/stats")
async def get_stats():
    return {
        **usage_stats,
        "total_events": usage_stats["passwords_checked"] + usage_stats["passwords_generated"],
    }


if __name__ == "__main__":
    # Support cloud hosting environments (Render, Railway, Heroku, etc.)
    env_port = os.getenv("PORT")
    
    if env_port:
        # Running in cloud production (SSL is handled automatically by Cloud Edge / Cloudflare)
        port = int(env_port)
        print(f"[*] Running in Cloud Production on port {port}")
        uvicorn.run("main:app", host="0.0.0.0", port=port, reload=False)
    else:
        # Running locally
        ensure_ssl_certificates()
        port = 8443
        print("================================================================")
        print(" [x] CyberGuard Security Server (Local HTTPS)")
        print(f" [x] Local URL: https://localhost:{port}")
        print("================================================================")

        uvicorn.run(
            "main:app",
            host="127.0.0.1",
            port=port,
            ssl_keyfile=str(KEY_FILE),
            ssl_certfile=str(CERT_FILE),
            reload=False
        )

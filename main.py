"""CyberMaxxing URL scanner. Set GOOGLE_SAFE_BROWSING_API_KEY to enable TI checks."""
import os
import re
from urllib.parse import urlparse

import httpx
from fastapi import FastAPI, HTTPException
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, HttpUrl

app = FastAPI(title="CyberMaxxing URL Scanner", version="1.0.0")
API_KEY = os.getenv("GOOGLE_SAFE_BROWSING_API_KEY", "")


class ScanRequest(BaseModel):
    url: HttpUrl


def heuristic_reasons(value: str) -> list[str]:
    parsed = urlparse(value)
    host = parsed.hostname or ""
    reasons = []
    if parsed.scheme != "https":
        reasons.append("Koneksi tidak menggunakan HTTPS.")
    if re.search(r"\b(login|verify|account|secure|wallet|update|signin|password|banking)\b", value, re.I):
        reasons.append("URL memuat kata yang sering dipakai dalam umpan phishing.")
    if "@" in value:
        reasons.append("URL menggunakan karakter @ yang dapat menyamarkan alamat tujuan.")
    if len(host.split(".")) > 4:
        reasons.append("Subdomain bertingkat dapat menyamarkan domain tujuan.")
    if host.startswith("xn--") or ".xn--" in host:
        reasons.append("Domain menggunakan karakter internasional yang dapat menyerupai karakter lain.")
    if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host):
        reasons.append("Alamat tujuan berupa IP, bukan nama domain.")
    if len(parsed.path + parsed.query) > 120:
        reasons.append("URL memiliki path atau parameter yang sangat panjang.")
    return reasons


@app.post("/api/scan")
async def scan(request: ScanRequest):
    value = str(request.url)
    reasons = heuristic_reasons(value)
    threat_matches = []
    source = "local_heuristic"
    if API_KEY:
        try:
            async with httpx.AsyncClient(timeout=8) as client:
                response = await client.get(
                    "https://safebrowsing.googleapis.com/v5/urls:search",
                    params={"key": API_KEY, "urls": value, "alt": "json"},
                )
                response.raise_for_status()
                threat_matches = response.json().get("threats", [])
            source = "google_safe_browsing"
            if threat_matches:
                reasons.insert(0, "Google Safe Browsing menandai URL ini sebagai ancaman.")
        except httpx.HTTPError as exc:
            raise HTTPException(status_code=502, detail="Threat intelligence tidak dapat dihubungi.") from exc
    if not reasons:
        reasons.append("Tidak ditemukan indikasi ancaman pada sumber pemeriksaan.")
    status = "Malicious" if threat_matches else ("Suspicious" if heuristic_reasons(value) else "Safe")
    confidence = "99%" if threat_matches else ("65%" if status == "Suspicious" else ("80%" if API_KEY else "—"))
    return {"url": value, "status": status, "confidence": confidence, "reasons": reasons, "source": source}


app.mount("/", StaticFiles(directory=".", html=True), name="static")

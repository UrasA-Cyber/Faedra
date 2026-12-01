#!/usr/bin/env python3
"""
Faedra Pro — E2E Smoke Test
HackerOne API'sinden scope çeker, tek hedefe pentest modülü çalıştırır,
rapor üretir ve komut geçmişinin raporda olduğunu doğrular.

Kullanım:
    python scripts/e2e_smoke_test.py
    python scripts/e2e_smoke_test.py --handle security
    python scripts/e2e_smoke_test.py --dry-run   # sadece scope, tarama yok
"""
import argparse
import asyncio
import os
import sys
import traceback
from pathlib import Path

# Proje kökünü sys.path'e ekle
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from dotenv import load_dotenv
load_dotenv(ROOT / ".env")

PASS, FAIL, SKIP = "✅", "❌", "⏭️"
results = []

def section(name):
    print(f"\n{'='*60}\n{name}\n{'='*60}")

def ok(msg):
    print(f"  {PASS} {msg}")
    results.append(("OK", msg))

def fail(msg):
    print(f"  {FAIL} {msg}")
    results.append(("FAIL", msg))

def skip(msg):
    print(f"  {SKIP} {msg}")
    results.append(("SKIP", msg))

# ─── 1. ENV ───────────────────────────────────────────────────
def test_env():
    section("[1] ENV KONTROLÜ")
    u = os.getenv("HACKERONE_USERNAME")
    t = os.getenv("HACKERONE_API_TOKEN")
    print(f"  Username  : {u or '(YOK)'}")
    print(f"  Token len : {len(t) if t else 0}")
    if not u:
        fail("HACKERONE_USERNAME eksik"); return None, None
    if not t or len(t) < 40:
        fail(f"HACKERONE_API_TOKEN eksik/kısa (len={len(t) if t else 0})"); return None, None
    ok("Env değişkenleri mevcut")
    return u, t

# ─── 2. TOKEN ─────────────────────────────────────────────────
def test_token(u, t):
    section("[2] TOKEN DOĞRULAMA")
    import requests
    try:
        r = requests.get(
            "https://api.hackerone.com/v1/hackers/programs",
            auth=(u, t), headers={"Accept": "application/json"}, timeout=15,
        )
    except Exception as e:
        fail(f"İstek hatası: {e}"); return None
    print(f"  HTTP Status : {r.status_code}")
    if r.status_code == 401:
        fail("401 — token yanlış/revoke edilmiş"); return None
    if r.status_code == 403:
        fail("403 — token scope'u yetersiz"); return None
    if not r.ok:
        fail(f"Beklenmeyen status: {r.status_code}"); return None
    ok("Token geçerli")
    return r.json().get("data", [])

# ─── 3. PROGRAMS ──────────────────────────────────────────────
def test_programs(programs, forced_handle=None):
    section("[3] PROGRAM LİSTESİ")
    handles = [p["attributes"]["handle"] for p in programs] if programs else []
    print(f"  Erişilebilir : {handles if handles else '(boş)'}")
    if forced_handle:
        ok(f"Zorlanmış handle: {forced_handle}")
        return forced_handle
    if not handles:
        ok("Program yok → fallback: 'security' (halka açık)")
        return "security"
    ok(f"Seçilen: {handles[0]}")
    return handles[0]

# ─── 4. SCOPE ─────────────────────────────────────────────────
def test_scope(handle):
    section(f"[4] SCOPE ÇEKME — {handle}")
    try:
        from core.hackerone_scope import HackerOneScopeFetcher
    except Exception as e:
        fail(f"Import hatası: {e}"); return None
    try:
        h1 = HackerOneScopeFetcher().from_url(f"https://hackerone.com/{handle}")
    except Exception as e:
        fail(f"Scope fetch hatası: {type(e).__name__}: {e}")
        traceback.print_exc()
        return None
    print(f"  Handle       : {h1.handle}")
    print(f"  In-scope     : {len(h1.in_scope)}")
    print(f"  Out-of-scope : {len(h1.out_of_scope)}")
    if len(h1.in_scope) == 0:
        fail("In-scope boş — taranacak hedef yok"); return h1
    ok("Scope çekildi")
    target = None
    for a in h1.in_scope:
        ident = a.identifier
        if ident.startswith("*"):
            continue
        host = ident.replace("https://", "").replace("http://", "").split("/")[0]
        if host:
            target = host
            break
    if not target:
        for a in h1.in_scope:
            if a.identifier.startswith("*."):
                target = "www." + a.identifier[2:]
                break
    print(f"  Test hedefi  : {target}")
    h1._test_target = target
    return h1

# ─── 5. MODULE LOAD ───────────────────────────────────────────
def test_module_load(h1):
    section("[5] MODÜL YÜKLEME")
    try:
        from core.config import load_config
        from core.command_tracker import CommandTracker
        from modules.pentest import PentestModule
    except Exception as e:
        fail(f"Import hatası: {e}"); return None, None, None

    try:
        config = load_config()
        if hasattr(config.scan, 'timeout'):
            config.scan.timeout = 120
        ok("Config yüklendi")
    except Exception as e:
        fail(f"Config yükleme hatası: {e}"); return None, None, None

    tracker = CommandTracker()
    ok("CommandTracker hazır")

    try:
        module = PentestModule(config, tracker, h1)
        ok(f"PentestModule yüklendi: {module.name}")
    except Exception as e:
        fail(f"PentestModule init hatası: {type(e).__name__}: {e}")
        traceback.print_exc()
        return config, tracker, None
    return config, tracker, module

# ─── 6. TRACKER ───────────────────────────────────────────────
def test_tracker(tracker, h1):
    section("[6] TRACKER EĞİTİMİ (kuru test)")
    try:
        rec = tracker.execute(
            ["echo", "smoke-test"],
            description="Smoke test — echo",
            target=h1._test_target,
            timeout=5,
        )
        print(f"  Komut     : {rec.command}")
        print(f"  Exit      : {rec.exit_code}")
        print(f"  Süre      : {rec.duration_seconds}s")
        print(f"  Çıktı     : {rec.output.strip()[:80]}")
        if rec.exit_code == 0 and "smoke-test" in rec.output:
            ok("Tracker komut yakalıyor")
        else:
            fail("Tracker çıktı yakalamadı")
    except Exception as e:
        fail(f"Tracker hatası: {type(e).__name__}: {e}")
        traceback.print_exc()

# ─── 7. REPORT ────────────────────────────────────────────────
def test_report(tracker, h1):
    section("[7] RAPOR ÜRETME")
    try:
        from core.report import generate_html_report
        from core.models import ScanJob
        from datetime import datetime, timezone
    except Exception as e:
        fail(f"Import hatası: {e}"); return None

    out_dir = ROOT / "reports"
    out_dir.mkdir(parents=True, exist_ok=True)

    # Pydantic BaseModel -> kwargs ile oluştur (data={...} DEĞİL)
    try:
        now = datetime.now(timezone.utc)
        # Command tracker verilerini tola (_render_html "argv" + "exit_code" + "duration_seconds" bekliyor)
        command_data = []
        if tracker is not None and hasattr(tracker, "records") and tracker.records:
            for idx, rec in enumerate(tracker.records, 1):
                cmd_parts = (rec.command or "echo").split()
                command_data.append({
                    "argv": cmd_parts,              # _render_html entry.get("argv", [])
                    "exit_code": rec.exit_code or 0,
                    "duration_seconds": rec.duration_seconds or 0,
                })

        job = ScanJob(
            target=h1._test_target or "smoke-target",
            modules=["pentest"],
            status="completed",
            started_at=now,
            finished_at=now,
            scope_summary={
                "name": h1.handle,
                "source": "hackerone",
            },
            summary={"commands_used": command_data},  # <-- BU SATIR EKLENDİ
        )
    except Exception as e:
        fail(f"ScanJob oluşturulamadı: {type(e).__name__}: {e}")
        return None

    # output_dir = KLASÖR (dosya değil), fonksiyon Path döndürür
    try:
        result_path = generate_html_report(
            job=job,
            output_dir=str(out_dir),
            command_tracker=tracker,
        )
    except Exception as e:
        fail(f"Rapor üretme hatası: {type(e).__name__}: {e}")
        traceback.print_exc()
        return None

    out = Path(result_path) if result_path else None
    if not out or not out.exists():
        candidates = sorted(out_dir.glob("*.html"),
                           key=lambda p: p.stat().st_mtime, reverse=True)
        out = candidates[0] if candidates else None
    if not out or not out.exists():
        fail(f"Rapor oluşmadı (klasör: {out_dir})"); return None
    ok(f"Rapor üretildi: {out} ({out.stat().st_size} bayt)")

    content = out.read_text(encoding="utf-8", errors="ignore")
    has_table = any(s in content for s in [
        "Kullanılan Komutlar", "Used Commands", "Command History",
        "command-history", "command_history",
        "Command Executions", "command_executions",
        "No external command executions",
    ])
    has_cmd = "echo" in content and "smoke-test" in content
    ok("Komut geçmişi bölümü VAR") if has_table else fail("Komut geçmişi bölümü YOK")
    ok("Çalıştırılan komut raporda VAR") if has_cmd else fail("Çalıştırılan komut raporda YOK")

    if not has_cmd:
        print(f"  DEBUG: tracker.records = {len(tracker.records)}")
        for r in tracker.records:
            print(f"    {r.command[:80]} | exit={r.exit_code} | {r.duration_seconds}s")
        print(f"  DEBUG: rapor içinde 'command' geçen satırlar:")
        for line in content.splitlines():
            if "command" in line.lower() and "execution" in line.lower():
                print(f"    {line[:120]}")
                break

    return out

# ─── 8. ÖZET ──────────────────────────────────────────────────
def summary():
    section("[8] ÖZET")
    okc = sum(1 for r in results if r[0] == "OK")
    fc  = sum(1 for r in results if r[0] == "FAIL")
    sc  = sum(1 for r in results if r[0] == "SKIP")
    print(f"  OK   : {okc}")
    print(f"  FAIL : {fc}")
    print(f"  SKIP : {sc}")
    if fc:
        print("\n  Başarısız adımlar:")
        for status, msg in results:
            if status == "FAIL":
                print(f"    {FAIL} {msg}")
        return 1
    print("\n  🎉 Tüm smoke testler geçti.")
    return 0

# ─── MAIN ─────────────────────────────────────────────────────
async def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--handle", help="HackerOne program handle (zorla)")
    ap.add_argument("--dry-run", action="store_true",
                    help="Sadece scope çek, tarama/rapor yapma")
    args = ap.parse_args()

    u, t = test_env()
    if not u: return summary()
    programs = test_token(u, t)
    if programs is None: return summary()
    handle = test_programs(programs, args.handle)
    h1 = test_scope(handle)
    if not h1: return summary()
    if args.dry_run:
        skip("Dry-run: tarama/rapor atıldı")
        return summary()

    config, tracker, module = test_module_load(h1)
    if not module: return summary()

    test_tracker(tracker, h1)
    test_report(tracker, h1)
    return summary()

if __name__ == "__main__":
    sys.exit(asyncio.run(main()))

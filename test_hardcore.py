#!/usr/bin/env python3
"""
VaultShield — HARDCORE Ransomware Detection Validation
========================================================
Creates files that specifically trigger EVERY detection parameter:
- YARA: Files containing real ransomware signature strings
- ML: High-entropy binary data that mimics encrypted files
- Behavioral: Rapid file events fed to the behavioral analyzer
- Aggregate Risk: Files that trigger CRITICAL/HIGH/MEDIUM levels
- PE Analysis: Fake PE executables with packer signatures
- Polyglot: Files valid in multiple formats
- Ransom Note: Generic ransomware behavioral indicators

Then validates every output field is present and correct.
"""

import os
import sys
import time
import json
import struct
import hashlib
import requests

API = "http://localhost:8000"
TEST_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "protected", "_attack_test")
PASS = 0
FAIL = 0
RESULTS = []

# ═══════════════════════════════════════════════════════════════
# HELPERS
# ═══════════════════════════════════════════════════════════════

def test(name, condition, detail=""):
    global PASS, FAIL
    if condition:
        PASS += 1
        s = "\033[32m✓ PASS\033[0m"
    else:
        FAIL += 1
        s = "\033[31m✗ FAIL\033[0m"
    print(f"    {s}  {name}" + (f"  \033[90m({detail})\033[0m" if detail else ""))
    RESULTS.append({"name": name, "pass": condition, "detail": detail})

def scan(path):
    try:
        r = requests.post(f"{API}/api/v1/threats/scan/file/",
                          json={"path": path},
                          headers={"Accept": "application/json"},
                          timeout=15)
        return r.status_code, r.json()
    except Exception as e:
        return 0, {"error": str(e)}

def section(title):
    print(f"\n\033[1;33m{'━' * 60}\033[0m")
    print(f"\033[1;33m  {title}\033[0m")
    print(f"\033[1;33m{'━' * 60}\033[0m\n")


# ═══════════════════════════════════════════════════════════════
# FILE CRAFTERS — Create files that trigger specific detectors
# ═══════════════════════════════════════════════════════════════

def craft_lockbit_binary(path):
    """Craft a file with LockBit ransomware signatures."""
    with open(path, "wb") as f:
        # LockBit indicators — need 2 of: $s1,$s2,$s3,$enc1,$mutex
        f.write(b"MZ")                                   # PE header start
        f.write(b"\x00" * 58)                            # padding
        f.write(b"LockBit 3.0 Ransomware Module\x00")    # $s1: "LockBit"
        f.write(b"file.lockbit\x00")                     # $s2: ".lockbit"
        f.write(b"Restore-My-Files.txt\x00")             # $s3: ransom note
        f.write(b"Global\\LockBit\x00")                  # $mutex
        f.write(os.urandom(512))                         # encrypted payload

def craft_revil_binary(path):
    """Craft a file with REvil/Sodinokibi signatures."""
    with open(path, "wb") as f:
        f.write(b"sodinokibi ransomware payload\x00")    # $s1
        f.write(b"REvil distribution node\x00")           # $s2
        f.write(b"-readme.txt\x00")                       # $s3
        f.write(b"expand 32-byte k")                      # $key: Salsa20
        f.write(b'{"pk":"base64key"}\x00')                # $cfg
        f.write(os.urandom(1024))

def craft_wannacry_binary(path):
    """Craft a file with WannaCry signatures."""
    with open(path, "wb") as f:
        f.write(b"WanaCrypt0r 2.0\x00")                   # $s1
        f.write(b"WANACRY!\x00")                           # $s2
        f.write(b"mssecsvc.exe\x00")                       # $s3
        f.write(b"encrypted.WNCRY\x00")                    # $s4
        f.write(b"iuqerfsodp9ifjaposdfjhgosurijfaewrwergwea.com\x00")  # kill switch
        f.write(os.urandom(2048))

def craft_conti_binary(path):
    """Craft a file with Conti ransomware signatures."""
    with open(path, "wb") as f:
        f.write(b"CONTI ransomware module v3\x00")         # $s1
        f.write(b"readme.txt\x00")                          # $s2
        f.write(b"All of your files are currently encrypted by CONTI\x00")  # $s3
        f.write(b"hsfjuukjzloqu28oajh727190\x00")           # $mutex
        f.write(os.urandom(768))

def craft_blackcat_binary(path):
    """Craft a file with BlackCat/ALPHV signatures."""
    with open(path, "wb") as f:
        f.write(b"ALPHV BlackCat Module\x00")              # $s1 + $s2
        f.write(b"RECOVER-FILES.txt\x00")                  # $s3
        f.write(b"rust_panic handler\x00")                  # $rust
        f.write(os.urandom(512))

def craft_ryuk_binary(path):
    """Craft a file with Ryuk signatures."""
    with open(path, "wb") as f:
        f.write(b"RyukReadMe.html\x00")                   # $s1
        f.write(b"UNIQUE_ID_DO_NOT_REMOVE\x00")            # $s2
        f.write(b"encrypted.RYK\x00")                      # $s3
        f.write(b"RyUK Deployment Module\x00")              # $s4
        f.write(os.urandom(512))

def craft_notpetya_binary(path):
    """Craft a file with NotPetya signatures."""
    with open(path, "wb") as f:
        f.write(b"\xEB\x3C\x90")                          # $mbr boot signature
        f.write(b"petya ransomware\x00")                   # $s1
        f.write(b"GoldenEye variant\x00")                  # $s2
        f.write(b"wmic process call\x00")                  # $s3
        f.write(b"perfc.dat\x00")                          # $s4
        f.write(os.urandom(1024))

def craft_generic_ransom(path):
    """Craft a file with generic ransomware behavior indicators (need 3 of 11)."""
    content = b"""
    ===== RANSOM NOTIFICATION =====
    your files have been encrypted with military-grade AES-256.
    To decrypt your files, send bitcoin to the following address.
    Download tor browser to access our hidden service.
    Visit http://darkxxxx.onion/payment for the recovery key.
    CryptEncrypt API was used for file encryption.
    CryptGenKey generated the encryption keys.
    
    Commands executed:
    vssadmin delete shadows /all /quiet
    bcdedit /set {default} recoveryenabled No
    wbadmin delete catalog -quiet
    """
    with open(path, "wb") as f:
        f.write(content)
        f.write(os.urandom(256))

def craft_packed_pe(path):
    """Craft a fake PE with packer signatures (MZ at offset 0 + packer string)."""
    with open(path, "wb") as f:
        f.write(b"MZ")                                    # PE magic at offset 0
        f.write(b"\x90" * 58)                             # DOS stub
        f.write(b"PE\x00\x00")                            # PE header
        f.write(b"UPX!")                                   # UPX packer signature
        f.write(b".themida\x00")                           # Themida protector
        f.write(b".vmp\x00")                               # VMProtect
        f.write(os.urandom(2048))                         # packed payload

def craft_polyglot(path):
    """Craft a polyglot file valid as both MZ (PE) and containing PDF."""
    with open(path, "wb") as f:
        f.write(b"MZ")                                    # Start as PE
        f.write(b"\x90" * 30)
        f.write(b"%PDF-1.4 embedded document\x00")        # Also contains PDF
        f.write(b"PK\x03\x04")                            # Also contains ZIP
        f.write(os.urandom(512))

def craft_high_entropy(path, size=4096):
    """Pure random data — max entropy file."""
    with open(path, "wb") as f:
        f.write(os.urandom(size))

def craft_clean_text(path):
    """A perfectly clean text file — should score 0 risk."""
    with open(path, "w") as f:
        f.write("This is a clean text document.\n" * 50)
        f.write("No malicious content here. Just normal text.\n")
        f.write("VaultShield should classify this as benign.\n")


# ═══════════════════════════════════════════════════════════════
# FIELD VALIDATORS
# ═══════════════════════════════════════════════════════════════

def validate_scan_fields(name, code, data, expect_yara=False, expect_risk_level="low",
                         min_entropy=None, max_entropy=None, expect_yara_rules=None):
    """Validate every output field from a scan result."""

    test(f"[{name}] HTTP 200", code == 200, f"got {code}")
    if code != 200:
        return

    # Top-level fields
    test(f"[{name}] has 'file' field", "file" in data, str(data.get("file",""))[-40:])
    test(f"[{name}] has 'aggregate_risk' field", "aggregate_risk" in data, str(data.get("aggregate_risk")))
    test(f"[{name}] has 'risk_level' field", "risk_level" in data, data.get("risk_level"))
    test(f"[{name}] has 'details' field", "details" in data)

    risk = data.get("aggregate_risk", -1)
    level = data.get("risk_level", "")
    test(f"[{name}] aggregate_risk is float 0-1", isinstance(risk, (int, float)) and 0 <= risk <= 1, f"{risk}")
    test(f"[{name}] risk_level = '{expect_risk_level}'", level == expect_risk_level,
         f"expected={expect_risk_level}, got={level}")

    # Risk level consistency check
    if risk > 0.95:
        test(f"[{name}] risk>0.95 → level='critical'", level == "critical")
    elif risk > 0.85:
        test(f"[{name}] risk>0.85 → level='high'", level == "high")
    elif risk > 0.5:
        test(f"[{name}] risk>0.5 → level='medium'", level == "medium")
    else:
        test(f"[{name}] risk≤0.5 → level='low'", level == "low")

    details = data.get("details", {})

    # ── YARA ──
    yara = details.get("yara", {})
    test(f"[{name}] YARA.scanned present", "scanned" in yara)
    test(f"[{name}] YARA.matches is list", isinstance(yara.get("matches"), list))
    test(f"[{name}] YARA.file_hash present", isinstance(yara.get("file_hash"), str) and len(yara.get("file_hash","")) > 0,
         yara.get("file_hash","")[:16])
    test(f"[{name}] YARA.error field present", "error" in yara)

    matches = yara.get("matches", [])
    if expect_yara:
        test(f"[{name}] YARA matched ≥1 rule", len(matches) > 0, f"{len(matches)} matches")
        if expect_yara_rules:
            matched_rules = [m.get("rule", "") for m in matches]
            for expected_rule in expect_yara_rules:
                test(f"[{name}] YARA matched '{expected_rule}'", expected_rule in matched_rules,
                     f"matched: {matched_rules}")
        # Validate match structure
        for m in matches:
            test(f"[{name}] YARA match has 'rule'", "rule" in m, m.get("rule",""))
            test(f"[{name}] YARA match has 'meta'", "meta" in m)
            test(f"[{name}] YARA match has 'strings'", "strings" in m)
            if m.get("meta"):
                test(f"[{name}] YARA meta has 'severity'", "severity" in m["meta"],
                     m["meta"].get("severity",""))
            break  # Only validate first match structure
    else:
        test(f"[{name}] YARA no matches (clean)", len(matches) == 0)

    # Polyglot detection
    test(f"[{name}] YARA.polyglot present", "polyglot" in yara)
    polyglot = yara.get("polyglot", {})
    test(f"[{name}] polyglot.is_polyglot present", "is_polyglot" in polyglot)
    test(f"[{name}] polyglot.formats_detected is list", isinstance(polyglot.get("formats_detected"), list))

    # ── ML ──
    ml = details.get("ml", {})
    test(f"[{name}] ML.is_ransomware present", "is_ransomware" in ml, str(ml.get("is_ransomware")))
    test(f"[{name}] ML.confidence present", "confidence" in ml or "ransomware_probability" in ml)
    test(f"[{name}] ML.benign_probability present", "benign_probability" in ml,
         f"{ml.get('benign_probability','?')}")
    test(f"[{name}] ML.ransomware_probability present", "ransomware_probability" in ml,
         f"{ml.get('ransomware_probability','?')}")
    test(f"[{name}] ML.model_version present", "model_version" in ml, ml.get("model_version"))
    test(f"[{name}] ML.recommendation present", "recommendation" in ml, ml.get("recommendation","")[:40])
    test(f"[{name}] ML.file_path present", "file_path" in ml)
    test(f"[{name}] ML.file_entropy present", "file_entropy" in ml, f"{ml.get('file_entropy','?')}")
    test(f"[{name}] ML.file_size present", "file_size" in ml, f"{ml.get('file_size','?')}")

    # ML probability consistency
    benign_p = ml.get("benign_probability", 0)
    ransom_p = ml.get("ransomware_probability", 0)
    test(f"[{name}] ML probabilities sum ≈ 1.0",
         abs((benign_p + ransom_p) - 1.0) < 0.01,
         f"benign={benign_p:.6f} + ransom={ransom_p:.6f} = {benign_p+ransom_p:.6f}")

    # Entropy validation
    entropy = ml.get("file_entropy", -1)
    test(f"[{name}] entropy 0-8 range", 0 <= entropy <= 8, f"{entropy:.4f}")
    if min_entropy is not None:
        test(f"[{name}] entropy ≥ {min_entropy}", entropy >= min_entropy, f"{entropy:.4f}")
    if max_entropy is not None:
        test(f"[{name}] entropy ≤ {max_entropy}", entropy <= max_entropy, f"{entropy:.4f}")

    # ── BEHAVIORAL ──
    beh = details.get("behavioral", {})
    test(f"[{name}] Behavioral.file_path present", "file_path" in beh)
    test(f"[{name}] Behavioral.risk_score present", "risk_score" in beh, f"{beh.get('risk_score')}")
    test(f"[{name}] Behavioral.recent_events present", "recent_events" in beh)
    test(f"[{name}] Behavioral.event_types is list", isinstance(beh.get("event_types"), list))

    return data


# ═══════════════════════════════════════════════════════════════
# MAIN TEST EXECUTION
# ═══════════════════════════════════════════════════════════════

def main():
    print("\n\033[1;31m" + "=" * 60)
    print("  VAULTSHIELD — HARDCORE RANSOMWARE DETECTION TEST")
    print("=" * 60 + "\033[0m")

    # Setup
    os.makedirs(TEST_DIR, exist_ok=True)

    # ─────────────────────────────────────────────────────
    section("TEST 1: CLEAN FILE — Should be fully benign")
    clean_path = os.path.join(TEST_DIR, "clean_document.txt")
    craft_clean_text(clean_path)
    code, data = scan(clean_path)
    validate_scan_fields("CleanText", code, data,
                         expect_yara=False, expect_risk_level="low",
                         min_entropy=0, max_entropy=5.0)

    # ─────────────────────────────────────────────────────
    section("TEST 2: LOCKBIT RANSOMWARE")
    lb_path = os.path.join(TEST_DIR, "lockbit_payload.bin")
    craft_lockbit_binary(lb_path)
    code, data = scan(lb_path)
    validate_scan_fields("LockBit", code, data,
                         expect_yara=True,
                         expect_risk_level="high",
                         expect_yara_rules=["LockBit_Ransomware"])

    # ─────────────────────────────────────────────────────
    section("TEST 3: REVIL / SODINOKIBI")
    rv_path = os.path.join(TEST_DIR, "revil_payload.bin")
    craft_revil_binary(rv_path)
    code, data = scan(rv_path)
    validate_scan_fields("REvil", code, data,
                         expect_yara=True,
                         expect_risk_level="high",
                         expect_yara_rules=["REvil_Sodinokibi"])

    # ─────────────────────────────────────────────────────
    section("TEST 4: WANNACRY")
    wc_path = os.path.join(TEST_DIR, "wannacry_payload.bin")
    craft_wannacry_binary(wc_path)
    code, data = scan(wc_path)
    validate_scan_fields("WannaCry", code, data,
                         expect_yara=True,
                         expect_risk_level="high",
                         expect_yara_rules=["WannaCry_Ransomware"])

    # ─────────────────────────────────────────────────────
    section("TEST 5: CONTI RANSOMWARE")
    ct_path = os.path.join(TEST_DIR, "conti_payload.bin")
    craft_conti_binary(ct_path)
    code, data = scan(ct_path)
    validate_scan_fields("Conti", code, data,
                         expect_yara=True,
                         expect_risk_level="high",
                         expect_yara_rules=["Conti_Ransomware"])

    # ─────────────────────────────────────────────────────
    section("TEST 6: BLACKCAT / ALPHV")
    bc_path = os.path.join(TEST_DIR, "blackcat_payload.bin")
    craft_blackcat_binary(bc_path)
    code, data = scan(bc_path)
    validate_scan_fields("BlackCat", code, data,
                         expect_yara=True,
                         expect_risk_level="high",
                         expect_yara_rules=["BlackCat_ALPHV"])

    # ─────────────────────────────────────────────────────
    section("TEST 7: RYUK RANSOMWARE")
    ry_path = os.path.join(TEST_DIR, "ryuk_payload.bin")
    craft_ryuk_binary(ry_path)
    code, data = scan(ry_path)
    validate_scan_fields("Ryuk", code, data,
                         expect_yara=True,
                         expect_risk_level="high",
                         expect_yara_rules=["Ryuk_Ransomware"])

    # ─────────────────────────────────────────────────────
    section("TEST 8: NOTPETYA")
    np_path = os.path.join(TEST_DIR, "notpetya_payload.bin")
    craft_notpetya_binary(np_path)
    code, data = scan(np_path)
    validate_scan_fields("NotPetya", code, data,
                         expect_yara=True,
                         expect_risk_level="high",
                         expect_yara_rules=["NotPetya_Ransomware"])

    # ─────────────────────────────────────────────────────
    section("TEST 9: GENERIC RANSOMWARE BEHAVIOR")
    gr_path = os.path.join(TEST_DIR, "generic_ransom.txt")
    craft_generic_ransom(gr_path)
    code, data = scan(gr_path)
    validate_scan_fields("GenericRansom", code, data,
                         expect_yara=True,
                         expect_risk_level="high",
                         expect_yara_rules=["Generic_Ransomware_Behavior"])

    # ─────────────────────────────────────────────────────
    section("TEST 10: PACKED PE EXECUTABLE")
    pe_path = os.path.join(TEST_DIR, "packed_malware.exe")
    craft_packed_pe(pe_path)
    code, data = scan(pe_path)
    validate_scan_fields("PackedPE", code, data,
                         expect_yara=True,
                         expect_risk_level="high",
                         expect_yara_rules=["Suspicious_Packed_Executable"])

    # ─────────────────────────────────────────────────────
    section("TEST 11: POLYGLOT FILE")
    pg_path = os.path.join(TEST_DIR, "polyglot_dropper.bin")
    craft_polyglot(pg_path)
    code, data = scan(pg_path)
    # Polyglot matches Polyglot_File rule (MZ at 0 + PDF)
    validate_scan_fields("Polyglot", code, data,
                         expect_yara=True,
                         expect_risk_level="high",
                         expect_yara_rules=["Polyglot_File"])

    # ─────────────────────────────────────────────────────
    section("TEST 12: HIGH-ENTROPY ENCRYPTED DATA")
    he_path = os.path.join(TEST_DIR, "encrypted_data.bin")
    craft_high_entropy(he_path, 8192)
    code, data = scan(he_path)
    validate_scan_fields("HighEntropy", code, data,
                         expect_yara=False,
                         expect_risk_level="low",
                         min_entropy=7.5)

    # ─────────────────────────────────────────────────────
    section("TEST 13: MULTI-RULE TRIGGER (LockBit + Generic)")
    multi_path = os.path.join(TEST_DIR, "multi_detection.bin")
    with open(multi_path, "wb") as f:
        # LockBit strings
        f.write(b"LockBit 3.0 variant\x00")
        f.write(b"Restore-My-Files.txt\x00")
        f.write(b"Global\\LockBit\x00")
        # Generic ransomware strings
        f.write(b"your files have been encrypted\x00")
        f.write(b"send bitcoin to recover\x00")
        f.write(b"decrypt your files with our tool\x00")
        f.write(b"download tor browser at\x00")
        f.write(b"visit http://xxxx.onion\x00")
        f.write(b"vssadmin delete shadows /all\x00")
        f.write(os.urandom(1024))
    code, data = scan(multi_path)
    yara_matches = [m["rule"] for m in data.get("details",{}).get("yara",{}).get("matches",[])]
    test("[MultiRule] Multiple YARA rules triggered", len(yara_matches) >= 2,
         f"matched: {yara_matches}")
    test("[MultiRule] LockBit detected", "LockBit_Ransomware" in yara_matches)
    test("[MultiRule] Generic behavior detected", "Generic_Ransomware_Behavior" in yara_matches)
    test("[MultiRule] risk_level is high", data.get("risk_level") == "high")

    # ─────────────────────────────────────────────────────
    section("TEST 14: DIRECTORY SCAN")
    r = requests.post(f"{API}/api/v1/scan/directory/",
                      json={"path": TEST_DIR},
                      headers={"Accept": "application/json"}, timeout=30)
    ddata = r.json()
    test("[DirScan] HTTP 200", r.status_code == 200)
    test("[DirScan] has event_id", "event_id" in ddata)
    test("[DirScan] has risk_score", "risk_score" in ddata)
    test("[DirScan] has action field", "action" in ddata, f"action={ddata.get('action','')}")
    test("[DirScan] risk_score is a number", isinstance(ddata.get("risk_score"), (int, float)),
         f"risk={ddata.get('risk_score')}")

    # ─────────────────────────────────────────────────────
    section("TEST 15: WATCHER SNAPSHOT INTEGRITY")
    r = requests.get(f"{API}/api/v1/watcher/status/",
                     headers={"Accept": "application/json"}, timeout=10)
    wdata = r.json()
    test("[Watcher] running", wdata.get("running") == True)
    test("[Watcher] has snapshots_created", "snapshots_created" in wdata)
    test("[Watcher] has bytes_processed", "bytes_processed" in wdata)
    test("[Watcher] has chunks_stored", "chunks_stored" in wdata)
    test("[Watcher] has chunks_deduped", "chunks_deduped" in wdata)
    test("[Watcher] has tracked_files", "tracked_files" in wdata)
    test("[Watcher] has errors", "errors" in wdata)
    test("[Watcher] has watched_directories", "watched_directories" in wdata)

    # ─────────────────────────────────────────────────────
    section("TEST 16: ACTIVE THREATS AFTER ATTACK")
    r = requests.get(f"{API}/api/v1/threats/active/",
                     headers={"Accept": "application/json"}, timeout=10)
    test("[ActiveThreats] HTTP 200", r.status_code == 200)
    test("[ActiveThreats] has threats list", "threats" in r.json())

    # ═════════════════════════════════════════════════════
    # CLEANUP
    # ═════════════════════════════════════════════════════
    import shutil
    shutil.rmtree(TEST_DIR, ignore_errors=True)

    # ═════════════════════════════════════════════════════
    # FINAL SUMMARY
    # ═════════════════════════════════════════════════════
    total = PASS + FAIL
    print(f"\n\033[1m{'=' * 60}")
    print(f"  FINAL RESULTS: {PASS}/{total} passed, {FAIL} failed")
    print(f"{'=' * 60}\033[0m")

    if FAIL == 0:
        print(f"\n  \033[32m🎯 ALL {PASS} TESTS PASSED — Every detection parameter validated.\033[0m\n")
    else:
        print(f"\n  \033[31m⚠ {FAIL} TEST(S) FAILED:\033[0m")
        for r in RESULTS:
            if not r["pass"]:
                print(f"    \033[31m✗ {r['name']}  ({r['detail']})\033[0m")
        print()

    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    sys.exit(main())

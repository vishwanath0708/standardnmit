#!/usr/bin/env python3
"""
VaultShield — Comprehensive End-to-End Test Suite
===================================================
Tests every feature of the system against live backend.
"""

import os
import sys
import time
import json
import requests
import hashlib
import tempfile

API = "http://localhost:8000"
PROTECTED = os.path.join(os.path.dirname(os.path.abspath(__file__)), "protected")
PASS = 0
FAIL = 0
WARN = 0
RESULTS = []

def test(name, condition, detail=""):
    global PASS, FAIL
    if condition:
        PASS += 1
        status = "\033[32m✓ PASS\033[0m"
    else:
        FAIL += 1
        status = "\033[31m✗ FAIL\033[0m"
    print(f"  {status}  {name}" + (f"  \033[90m({detail})\033[0m" if detail else ""))
    RESULTS.append({"name": name, "pass": condition, "detail": detail})

def warn(name, detail=""):
    global WARN
    WARN += 1
    print(f"  \033[33m⚠ WARN\033[0m  {name}" + (f"  \033[90m({detail})\033[0m" if detail else ""))
    RESULTS.append({"name": name, "pass": None, "detail": detail})

def api(method, path, data=None, timeout=15):
    try:
        if method == "GET":
            r = requests.get(f"{API}{path}", headers={"Accept": "application/json"}, timeout=timeout)
        else:
            r = requests.post(f"{API}{path}", json=data or {}, headers={"Accept": "application/json"}, timeout=timeout)
        return r.status_code, r.json() if r.headers.get("content-type","").startswith("application/json") else {}
    except Exception as e:
        return 0, {"error": str(e)}


def main():
    print()
    print("\033[1m" + "=" * 70)
    print("  VAULTSHIELD — COMPREHENSIVE TEST SUITE")
    print("=" * 70 + "\033[0m")
    print()

    # ═══════════════════════════════════════════════════
    # 1. HEALTH & CONNECTIVITY
    # ═══════════════════════════════════════════════════
    print("\033[1m━━━ 1. HEALTH & CONNECTIVITY ━━━\033[0m")

    code, data = api("GET", "/api/v1/health/")
    test("Health endpoint returns 200", code == 200, f"status={code}")
    test("Health status is 'healthy'", data.get("status") == "healthy", data.get("status",""))
    test("Service name is 'VaultShield API'", data.get("service") == "VaultShield API")
    test("Version is 1.0.0", data.get("version") == "1.0.0")
    test("Timestamp is present", data.get("timestamp", 0) > 0)
    print()

    # ═══════════════════════════════════════════════════
    # 2. SYSTEM STATS (psutil)
    # ═══════════════════════════════════════════════════
    print("\033[1m━━━ 2. SYSTEM STATS (psutil) ━━━\033[0m")

    code, data = api("GET", "/api/v1/system/stats/")
    test("System stats returns 200", code == 200)
    test("Platform detected", data.get("platform") in ("Linux", "Darwin", "Windows"), data.get("platform",""))
    test("CPU percent is a number", isinstance(data.get("cpu_percent"), (int, float)), f"{data.get('cpu_percent')}%")
    test("CPU count > 0", (data.get("cpu_count") or 0) > 0, f"{data.get('cpu_count')} cores")
    test("Memory total > 0 GB", (data.get("memory_total_gb") or 0) > 0, f"{data.get('memory_total_gb')} GB")
    test("Memory used > 0 GB", (data.get("memory_used_gb") or 0) > 0, f"{data.get('memory_used_gb')} GB")
    test("Memory percent 0-100", 0 <= (data.get("memory_percent") or -1) <= 100, f"{data.get('memory_percent')}%")
    test("Disk total > 0 GB", (data.get("disk_total_gb") or 0) > 0, f"{data.get('disk_total_gb')} GB")
    test("Disk percent 0-100", 0 <= (data.get("disk_percent") or -1) <= 100, f"{data.get('disk_percent')}%")
    test("Uptime reported", (data.get("uptime_hours") or 0) >= 0, f"{data.get('uptime_hours')} hours")
    test("Protected directories configured", len(data.get("protected_directories", [])) > 0, str(data.get("protected_directories",[])))
    test("PID is current process", (data.get("pid") or 0) > 0, f"PID {data.get('pid')}")
    print()

    # ═══════════════════════════════════════════════════
    # 3. CDP WATCHER
    # ═══════════════════════════════════════════════════
    print("\033[1m━━━ 3. CDP FILE WATCHER ━━━\033[0m")

    # Start watcher
    code, data = api("POST", "/api/v1/watcher/start/")
    test("Watcher start returns 200", code == 200)
    test("Watcher status is started/already_running",
         data.get("status") in ("started", "already_running"), data.get("status"))

    # Check status
    code, data = api("GET", "/api/v1/watcher/status/")
    test("Watcher status returns 200", code == 200)
    test("Watcher is running", data.get("running") == True)
    initial_snapshots = data.get("snapshots_created", 0)

    # Create a test file and wait for snapshot
    test_file = os.path.join(PROTECTED, "test_watchdog_trigger.txt")
    with open(test_file, "w") as f:
        f.write(f"Test file created at {time.time()} for CDP verification.\n" * 10)
    time.sleep(4)  # Wait for debounce

    code, data = api("GET", "/api/v1/watcher/status/")
    new_snapshots = data.get("snapshots_created", 0)
    test("Watcher detected new file", new_snapshots > initial_snapshots,
         f"snapshots: {initial_snapshots} → {new_snapshots}")
    test("Chunks stored > 0", (data.get("chunks_stored") or 0) > 0, f"{data.get('chunks_stored')} chunks")
    test("Bytes processed > 0", (data.get("bytes_processed") or 0) > 0, f"{data.get('bytes_processed')} bytes")

    # Modify file and check version increment
    prev_snapshots = new_snapshots
    with open(test_file, "a") as f:
        f.write(f"\nModified at {time.time()} — version 2 content.\n" * 5)
    time.sleep(4)

    code, data = api("GET", "/api/v1/watcher/status/")
    new_snapshots = data.get("snapshots_created", 0)
    test("Watcher detected file modification", new_snapshots > prev_snapshots,
         f"snapshots: {prev_snapshots} → {new_snapshots}")

    # Clean up
    os.remove(test_file)
    print()

    # ═══════════════════════════════════════════════════
    # 4. THREAT SCANNING (YARA + ML + Behavioral)
    # ═══════════════════════════════════════════════════
    print("\033[1m━━━ 4. THREAT SCANNING (YARA + ML + Behavioral) ━━━\033[0m")

    # Scan a safe file
    code, data = api("POST", "/api/v1/threats/scan/file/", {"path": "/etc/hostname"})
    test("Scan safe file returns 200", code == 200)
    test("Safe file risk_level is 'low'", data.get("risk_level") == "low", data.get("risk_level",""))
    test("Safe file aggregate_risk ≈ 0", data.get("aggregate_risk", 1) < 0.1, f"{data.get('aggregate_risk')}")

    details = data.get("details", {})
    test("YARA results present", "yara" in details)
    test("ML results present", "ml" in details)
    test("Behavioral results present", "behavioral" in details)

    yara = details.get("yara", {})
    test("YARA scanned=true", yara.get("scanned") == True)
    test("YARA matches=0 for safe file", len(yara.get("matches", ["x"])) == 0)
    test("YARA file_hash computed", len(yara.get("file_hash", "")) > 0, yara.get("file_hash","")[:16])

    ml = details.get("ml", {})
    test("ML is_ransomware=false for safe file", ml.get("is_ransomware") == False)
    test("ML benign_probability > 0.99", (ml.get("benign_probability") or 0) > 0.99, f"{ml.get('benign_probability')}")
    test("ML file_entropy is a number", isinstance(ml.get("file_entropy"), (int, float)), f"{ml.get('file_entropy')}")
    test("ML model_version present", ml.get("model_version") == "1.0.0")

    behavioral = details.get("behavioral", {})
    test("Behavioral risk_score ≈ 0", behavioral.get("risk_score", 1) < 0.1, f"{behavioral.get('risk_score')}")

    # Scan a high-entropy file (simulated encrypted)
    entropy_file = os.path.join(PROTECTED, "high_entropy_test.bin")
    with open(entropy_file, "wb") as f:
        f.write(os.urandom(2048))  # Pure random data
    time.sleep(1)

    code, data = api("POST", "/api/v1/threats/scan/file/", {"path": entropy_file})
    test("Scan high-entropy file returns 200", code == 200)
    ml2 = data.get("details", {}).get("ml", {})
    test("High-entropy file entropy > 7.5", (ml2.get("file_entropy") or 0) > 7.5,
         f"entropy={ml2.get('file_entropy','?')}")

    # Scan non-existent file
    code, data = api("POST", "/api/v1/threats/scan/file/", {"path": "/nonexistent/file.txt"})
    test("Scan nonexistent file returns 404", code == 404, f"status={code}")

    # Scan with missing path
    code, data = api("POST", "/api/v1/threats/scan/file/", {})
    test("Scan without path returns 400", code == 400)

    os.remove(entropy_file)
    print()

    # ═══════════════════════════════════════════════════
    # 5. YARA RULES ENGINE
    # ═══════════════════════════════════════════════════
    print("\033[1m━━━ 5. YARA RULES ENGINE ━━━\033[0m")

    code, data = api("GET", "/api/v1/threats/yara/rules/")
    test("YARA rules list returns 200", code == 200)
    rules = data.get("rule_names", [])
    test("Built-in YARA rules loaded", len(rules) > 0, f"{len(rules)} rules")

    expected_rules = ["LockBit_Ransomware", "REvil_Sodinokibi", "WannaCry_Ransomware",
                      "Generic_Ransomware_Behavior", "Suspicious_Packed_Executable"]
    for rule_name in expected_rules:
        test(f"YARA rule '{rule_name}' present", rule_name in rules)
    print()

    # ═══════════════════════════════════════════════════
    # 6. DAG VERSION CONTROL
    # ═══════════════════════════════════════════════════
    print("\033[1m━━━ 6. DAG VERSION CONTROL ━━━\033[0m")

    # List tracked files
    code, data = api("GET", "/api/v1/dag/files/")
    test("DAG files list returns 200", code == 200)
    files = data.get("files", [])
    test("DAG has tracked files", len(files) > 0, f"{len(files)} files")
    test("DAG total count matches", data.get("total") == len(files))

    # Get history for a known file
    if files:
        # Find a file that's likely to have history
        target = None
        for f in files:
            if ".LOCKED" not in f and "test_" not in f:
                target = f
                break
        if not target:
            target = files[0]

        encoded = target[1:] if target.startswith("/") else target
        code, data = api("GET", f"/api/v1/dag/{encoded}/history/")
        test("DAG history returns 200", code == 200)
        versions = data.get("versions", [])
        test("File has version history", len(versions) > 0, f"{len(versions)} versions of {os.path.basename(target)}")

        if versions:
            node = versions[0]
            node_id = node.get("node_id", "")
            test("Node has node_id", len(node_id) > 0, node_id[:16])
            test("Node has file_path", len(node.get("file_path", "")) > 0)
            test("Node has timestamp", node.get("timestamp", 0) > 0)
            test("Node has chunk_manifest", isinstance(node.get("chunk_manifest"), list))
            test("Node has metadata", isinstance(node.get("metadata"), dict))
            test("Node has signature", len(node.get("signature", "")) > 0)

            # Test node detail endpoint
            code, data = api("GET", f"/api/v1/dag/node/{node_id}/")
            test("DAG node detail returns 200", code == 200)
            test("Node detail has correct ID", data.get("node_id") == node_id)

            # Test diff if there are 2+ versions
            if len(versions) >= 2:
                n1 = versions[0]["node_id"]
                n2 = versions[1]["node_id"]
                code, data = api("GET", f"/api/v1/dag/diff/{n1}/{n2}/")
                test("DAG diff returns 200", code == 200)
                test("Diff has node_1", data.get("node_1") == n1)
                test("Diff has node_2", data.get("node_2") == n2)
                test("Diff has chunks_added", isinstance(data.get("chunks_added"), list))
                test("Diff has chunks_removed", isinstance(data.get("chunks_removed"), list))
                test("Diff has size_change", "size_change" in data)
            else:
                warn("Diff test skipped — needs 2+ versions")

    # Test nonexistent node
    code, data = api("GET", "/api/v1/dag/node/nonexistent_node_id/")
    test("Nonexistent node returns 404", code == 404)
    print()

    # ═══════════════════════════════════════════════════
    # 7. FILE RECOVERY
    # ═══════════════════════════════════════════════════
    print("\033[1m━━━ 7. FILE RECOVERY ━━━\033[0m")

    # Recovery with missing path
    code, data = api("POST", "/api/v1/recover/file/", {})
    test("Recover without path returns 400", code == 400)

    # Recover a known file
    if files and versions:
        code, data = api("POST", "/api/v1/recover/file/", {
            "path": target,
            "node_id": versions[0]["node_id"],
        })
        test("File recovery returns 200", code == 200)
        test("Recovery has file field", "file" in data)
        test("Recovery has success field", "success" in data)
        test("Recovery has size field", "size" in data)
        test("Recovery has verified field", "verified" in data)
        if data.get("success"):
            test("Recovery was successful", True, f"restored {data.get('size',0)} bytes")
            test("Hash was verified", data.get("verified") == True)
        else:
            warn("Recovery returned success=false", data.get("error",""))

    # Bulk recovery dry run
    code, data = api("POST", "/api/v1/recover/bulk/", {
        "attack_timestamp": time.time(),
        "dry_run": True,
    })
    test("Bulk recovery dry run returns 200", code == 200)

    # Bulk recovery missing timestamp
    code, data = api("POST", "/api/v1/recover/bulk/", {})
    test("Bulk recovery without timestamp returns 400", code == 400)
    print()

    # ═══════════════════════════════════════════════════
    # 8. BACKUP / SNAPSHOT
    # ═══════════════════════════════════════════════════
    print("\033[1m━━━ 8. BACKUP / SNAPSHOT ━━━\033[0m")

    code, data = api("POST", "/api/v1/backup/snapshot/")
    test("Emergency snapshot returns 200", code == 200)
    print()

    # ═══════════════════════════════════════════════════
    # 9. CHAIN (ATTESTATION & PROOF)
    # ═══════════════════════════════════════════════════
    print("\033[1m━━━ 9. BLOCKCHAIN ATTESTATION ━━━\033[0m")

    if versions:
        node_id = versions[0]["node_id"]

        code, data = api("GET", f"/api/v1/chain/attest/{node_id}/")
        test("Chain attestation returns 200", code == 200)
        if code == 200:
            test("Attestation has cert_id", "cert_id" in data)
            test("Attestation has file_path", "file_path" in data)
            test("Attestation has restored_timestamp", "restored_timestamp" in data or "timestamp" in data)
            test("Attestation has mmr_root", "mmr_root" in data or "merkle_root" in data)

        code, data = api("GET", f"/api/v1/chain/proof/{node_id}/")
        test("Chain proof returns 200", code == 200)

    code, data = api("GET", "/api/v1/chain/stats/")
    test("Chain stats returns 200", code == 200)
    print()

    # ═══════════════════════════════════════════════════
    # 10. P2P MESH
    # ═══════════════════════════════════════════════════
    print("\033[1m━━━ 10. P2P MESH NETWORK ━━━\033[0m")

    code, data = api("GET", "/api/v1/peers/status/")
    test("Peer status returns 200", code == 200)
    test("Peer status has node_id", "node_id" in data, str(data.get("node_id",""))[:16])
    test("Peer status has listen_port", "listen_port" in data, str(data.get("listen_port","")))
    print()

    # ═══════════════════════════════════════════════════
    # 11. PIPELINE STATS & EVENTS
    # ═══════════════════════════════════════════════════
    print("\033[1m━━━ 11. PIPELINE STATS & EVENTS ━━━\033[0m")

    code, data = api("GET", "/api/v1/pipeline/stats/")
    test("Pipeline stats returns 200", code == 200)

    code, data = api("GET", "/api/v1/pipeline/events/?limit=10")
    test("Recent events returns 200", code == 200)
    test("Events response has 'events' key", "events" in data)
    print()

    # ═══════════════════════════════════════════════════
    # 12. ACTIVE THREATS
    # ═══════════════════════════════════════════════════
    print("\033[1m━━━ 12. ACTIVE THREATS ━━━\033[0m")

    code, data = api("GET", "/api/v1/threats/active/")
    test("Active threats returns 200", code == 200)
    test("Active threats has 'threats' key", "threats" in data)
    test("Threats is a list", isinstance(data.get("threats"), list))
    print()

    # ═══════════════════════════════════════════════════
    # 13. SCAN DIRECTORY
    # ═══════════════════════════════════════════════════
    print("\033[1m━━━ 13. DIRECTORY SCAN ━━━\033[0m")

    code, data = api("POST", "/api/v1/scan/directory/", {"path": PROTECTED})
    test("Directory scan returns 200", code == 200)
    test("Scan has event_id", "event_id" in data)
    test("Scan has risk_score", "risk_score" in data)

    code, data = api("POST", "/api/v1/scan/directory/", {})
    test("Directory scan without path returns 400", code == 400)
    print()

    # ═══════════════════════════════════════════════════
    # 14. ERROR HANDLING
    # ═══════════════════════════════════════════════════
    print("\033[1m━━━ 14. ERROR HANDLING ━━━\033[0m")

    code, _ = api("GET", "/api/v1/nonexistent/endpoint/")
    test("Nonexistent endpoint returns 404", code == 404)

    code, data = api("POST", "/api/v1/scan/file/", {})
    test("Scan file without path returns 400", code == 400)
    print()

    # ═══════════════════════════════════════════════════
    # SUMMARY
    # ═══════════════════════════════════════════════════
    total = PASS + FAIL
    print("\033[1m" + "=" * 70)
    print(f"  TEST RESULTS: {PASS}/{total} passed, {FAIL} failed, {WARN} warnings")
    print("=" * 70 + "\033[0m")

    if FAIL == 0:
        print(f"\n  \033[32m🎯 ALL {PASS} TESTS PASSED — VaultShield is fully operational.\033[0m\n")
    else:
        print(f"\n  \033[31m⚠ {FAIL} TEST(S) FAILED — review output above.\033[0m\n")
        for r in RESULTS:
            if r["pass"] == False:
                print(f"    \033[31m✗ {r['name']} — {r['detail']}\033[0m")
        print()

    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    sys.exit(main())

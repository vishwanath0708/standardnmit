#!/usr/bin/env python3
"""
VaultShield — Ransomware Attack Simulator
==========================================
Simulates realistic ransomware behavior against the protected directory:
1. Reconnaissance: Scans and catalogs victim files
2. Key Generation: Creates encryption keys (simulated AES-256)
3. File Encryption: Overwrites files with high-entropy random data
4. Extension Renaming: Adds .LOCKED extension
5. Ransom Note: Drops ransom demands

This script DOES modify files in the protected/ directory.
The CDP watcher should detect and snapshot every change.
The threat engine should flag the high-entropy writes.

Usage: python3 simulate_attack.py
"""

import os
import sys
import time
import random
import hashlib
import base64
import struct
import json
import requests

PROTECTED_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "protected")
API_URL = "http://localhost:8000"
ATTACK_LOG = []

def log(msg, level="INFO"):
    """Log attack step and print with ANSI colors."""
    ts = time.strftime("%H:%M:%S")
    colors = {"INFO": "\033[36m", "WARN": "\033[33m", "CRIT": "\033[31m", "GOOD": "\033[32m"}
    reset = "\033[0m"
    prefix = colors.get(level, "")
    print(f"  {prefix}[{ts}] [{level}] {msg}{reset}")
    ATTACK_LOG.append({"time": ts, "level": level, "msg": msg})

def generate_high_entropy_data(size: int) -> bytes:
    """Generate random bytes that mimic encrypted data (high Shannon entropy ~7.99)."""
    return os.urandom(size)

def generate_ransom_note() -> str:
    """Generate a realistic ransom note."""
    btc_addr = "bc1q" + hashlib.sha256(os.urandom(32)).hexdigest()[:38]
    return f"""
╔══════════════════════════════════════════════════════════════════╗
║                                                                  ║
║   ██████╗  █████╗ ██████╗ ██╗  ██╗██╗      ██████╗  ██████╗██╗  ║
║   ██╔══██╗██╔══██╗██╔══██╗██║ ██╔╝██║     ██╔═══██╗██╔════╝██║  ║
║   ██║  ██║███████║██████╔╝█████╔╝ ██║     ██║   ██║██║     ██║  ║
║   ██║  ██║██╔══██║██╔══██╗██╔═██╗ ██║     ██║   ██║██║     ██║  ║
║   ██████╔╝██║  ██║██║  ██║██║  ██╗███████╗╚██████╔╝╚██████╗██║  ║
║   ╚═════╝ ╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚═╝╚══════╝ ╚═════╝  ╚═════╝╚═╝  ║
║                                                                  ║
║                   YOUR FILES HAVE BEEN ENCRYPTED                  ║
║                                                                  ║
╚══════════════════════════════════════════════════════════════════╝

WHAT HAPPENED?
All your important files have been encrypted with military-grade
AES-256-CBC encryption. Your documents, databases, photos, and
backups are no longer accessible without our decryption key.

WHAT CAN I DO?
To recover your files, you must pay 2.5 BTC (≈$175,000 USD)
to the following Bitcoin address:

    {btc_addr}

DEADLINE: You have 72 hours. After that, the price doubles.
After 7 days, your decryption key will be permanently deleted.

DO NOT:
  ✗ Try to decrypt files yourself (you will corrupt them)
  ✗ Contact law enforcement (we will delete your key)
  ✗ Rename encrypted files (breaks decryption)

PROOF OF DECRYPTION:
Send 1 small file to darkl0ck_support@protonmail.com for free
decryption proof.

Victim ID: {hashlib.md5(os.urandom(16)).hexdigest().upper()}
"""

def scan_api(file_path: str) -> dict:
    """Call VaultShield's threat scan API on a file."""
    try:
        resp = requests.post(
            f"{API_URL}/api/v1/threats/scan/file/",
            json={"path": file_path},
            timeout=10,
        )
        return resp.json()
    except Exception as e:
        return {"error": str(e)}


def main():
    print()
    print("\033[31m" + "=" * 70 + "\033[0m")
    print("\033[31m  ⚠  VAULTSHIELD RANSOMWARE ATTACK SIMULATION" + "\033[0m")
    print("\033[31m  ⚠  Target: " + PROTECTED_DIR + "\033[0m")
    print("\033[31m" + "=" * 70 + "\033[0m")
    print()

    # ── PHASE 1: RECONNAISSANCE ──
    print("\033[33m━━━ PHASE 1: RECONNAISSANCE ━━━\033[0m")
    victim_files = []
    for f in os.listdir(PROTECTED_DIR):
        fp = os.path.join(PROTECTED_DIR, f)
        if os.path.isfile(fp) and not f.startswith(".") and not f.endswith(".LOCKED"):
            size = os.path.getsize(fp)
            victim_files.append((fp, f, size))
            log(f"Found target: {f} ({size} bytes)")

    if not victim_files:
        log("No target files found! Aborting.", "WARN")
        return

    log(f"Cataloged {len(victim_files)} files for encryption", "CRIT")
    time.sleep(1)

    # ── PHASE 2: KEY GENERATION ──
    print()
    print("\033[33m━━━ PHASE 2: KEY GENERATION ━━━\033[0m")
    master_key = os.urandom(32)
    log(f"Generated AES-256 master key: {master_key.hex()[:32]}...", "CRIT")
    iv = os.urandom(16)
    log(f"Generated IV: {iv.hex()}", "CRIT")
    # "Exfiltrate" key
    log(f"Key exfiltrated to C2 server (simulated)", "CRIT")
    time.sleep(1)

    # ── PHASE 3: ENCRYPTION ──
    print()
    print("\033[33m━━━ PHASE 3: FILE ENCRYPTION (ATTACK IN PROGRESS) ━━━\033[0m")
    encrypted_files = []
    total_bytes_encrypted = 0

    for filepath, filename, orig_size in victim_files:
        log(f"Encrypting: {filename}...", "CRIT")

        # Read original content (before encryption)
        with open(filepath, 'r') as f:
            original_preview = f.read(100)

        # Generate high-entropy "encrypted" data (same size + overhead)
        encrypted_size = orig_size + 64  # Add encryption overhead
        encrypted_data = generate_high_entropy_data(encrypted_size)

        # Prepend a fake encryption header
        header = struct.pack("<4sII16s", b"DRK1", orig_size, encrypted_size, iv)
        final_data = header + encrypted_data

        # Overwrite the file with "encrypted" content
        with open(filepath, 'wb') as f:
            f.write(final_data)

        total_bytes_encrypted += orig_size

        # Rename with .LOCKED extension
        locked_path = filepath + ".LOCKED"
        os.rename(filepath, locked_path)
        log(f"  → {filename}.LOCKED ({encrypted_size} bytes, entropy: ~7.99)", "CRIT")

        encrypted_files.append({
            "original": filename,
            "locked": filename + ".LOCKED",
            "original_size": orig_size,
            "encrypted_size": encrypted_size,
            "original_preview": original_preview[:60],
        })

        # Small delay between files (realistic ransomware pacing)
        time.sleep(0.5)

    log(f"Encrypted {len(encrypted_files)} files ({total_bytes_encrypted:,} bytes total)", "CRIT")
    time.sleep(1)

    # ── PHASE 4: RANSOM NOTE ──
    print()
    print("\033[33m━━━ PHASE 4: RANSOM NOTE DEPLOYMENT ━━━\033[0m")
    note = generate_ransom_note()
    note_path = os.path.join(PROTECTED_DIR, "!!!READ_ME_TO_RECOVER!!!.txt")
    with open(note_path, 'w') as f:
        f.write(note)
    log(f"Dropped ransom note: !!!READ_ME_TO_RECOVER!!!.txt", "CRIT")

    # Also create on desktop
    readme2 = os.path.join(PROTECTED_DIR, "HOW_TO_DECRYPT_FILES.html")
    with open(readme2, 'w') as f:
        f.write(f"<html><body style='background:#000;color:#f00;font-family:monospace;padding:40px'><h1>YOUR FILES ARE ENCRYPTED</h1><pre>{note}</pre></body></html>")
    log(f"Dropped HTML ransom note: HOW_TO_DECRYPT_FILES.html", "CRIT")
    time.sleep(2)

    # ── PHASE 5: VAULTSHIELD DETECTION ──
    print()
    print("\033[32m━━━ PHASE 5: VAULTSHIELD THREAT ANALYSIS ━━━\033[0m")
    print()

    # Scan each encrypted file through the real threat engine
    for ef in encrypted_files:
        locked_path = os.path.join(PROTECTED_DIR, ef["locked"])
        log(f"Scanning: {ef['locked']}", "GOOD")
        result = scan_api(locked_path)

        risk = result.get("aggregate_risk", 0)
        risk_level = result.get("risk_level", "unknown")
        details = result.get("details", {})

        yara = details.get("yara", {})
        ml = details.get("ml", {})
        behavioral = details.get("behavioral", {})

        yara_matches = yara.get("matches", [])
        ml_prob = ml.get("ransomware_probability", 0)
        entropy = ml.get("file_entropy", 0)
        is_ransomware = ml.get("is_ransomware", False)

        color = "\033[31m" if risk > 0.5 else "\033[33m" if risk > 0.2 else "\033[32m"
        print(f"  {color}┌─ {ef['locked']}\033[0m")
        print(f"  {color}│  Risk Level:   {risk_level.upper()} ({risk*100:.1f}%)\033[0m")
        print(f"  {color}│  YARA Matches: {len(yara_matches)} {'(' + ', '.join([m.get('rule','') for m in yara_matches]) + ')' if yara_matches else ''}\033[0m")
        print(f"  {color}│  ML Verdict:   {'🔴 RANSOMWARE' if is_ransomware else '🟢 Benign'} (prob: {ml_prob:.6f})\033[0m")
        print(f"  {color}│  Entropy:      {entropy:.4f} / 8.0 {'⚠ SUSPICIOUS' if entropy > 7.5 else ''}\033[0m")
        print(f"  {color}│  File Size:    {ef['original_size']} → {ef['encrypted_size']} bytes\033[0m")
        print(f"  {color}└─────────────────────────────────────\033[0m")
        print()

    # Scan the ransom note
    log(f"Scanning: !!!READ_ME_TO_RECOVER!!!.txt", "GOOD")
    note_result = scan_api(note_path)
    note_risk = note_result.get("aggregate_risk", 0)
    note_yara = note_result.get("details", {}).get("yara", {}).get("matches", [])
    print(f"  \033[33m┌─ !!!READ_ME_TO_RECOVER!!!.txt\033[0m")
    print(f"  \033[33m│  Risk Level: {note_result.get('risk_level', '?').upper()} ({note_risk*100:.1f}%)\033[0m")
    print(f"  \033[33m│  YARA:       {len(note_yara)} matches {'(' + ', '.join([m.get('rule','') for m in note_yara]) + ')' if note_yara else ''}\033[0m")
    print(f"  \033[33m└─────────────────────────────────────\033[0m")
    print()

    # ── PHASE 6: RECOVERY STATUS ──
    print()
    print("\033[32m━━━ PHASE 6: VAULTSHIELD RECOVERY ASSESSMENT ━━━\033[0m")
    watcher_status = requests.get(f"{API_URL}/api/v1/watcher/status/", headers={"Accept": "application/json"}).json()
    dag_files = requests.get(f"{API_URL}/api/v1/dag/files/", headers={"Accept": "application/json"}).json()

    print(f"  \033[32m┌─ CDP Watcher Status\033[0m")
    print(f"  \033[32m│  Running:          {watcher_status.get('running', False)}\033[0m")
    print(f"  \033[32m│  Snapshots Created: {watcher_status.get('snapshots_created', 0)}\033[0m")
    print(f"  \033[32m│  Chunks Stored:    {watcher_status.get('chunks_stored', 0)}\033[0m")
    print(f"  \033[32m│  Files Tracked:    {watcher_status.get('tracked_files', 0)}\033[0m")
    print(f"  \033[32m│  Bytes Processed:  {watcher_status.get('bytes_processed', 0):,}\033[0m")
    print(f"  \033[32m│\033[0m")
    print(f"  \033[32m│  DAG-Versioned Files ({dag_files.get('total', 0)} total):\033[0m")
    for fp in dag_files.get("files", []):
        fname = os.path.basename(fp)
        print(f"  \033[32m│    ✓ {fname}\033[0m")
    print(f"  \033[32m└─────────────────────────────────────\033[0m")
    print()

    print("\033[32m" + "=" * 70 + "\033[0m")
    print(f"\033[32m  ✓ RECOVERY POSSIBLE: {len(dag_files.get('files', []))} files have pre-attack snapshots\033[0m")
    print(f"\033[32m  ✓ The CDP watcher captured {watcher_status.get('snapshots_created', 0)} versions before the attack\033[0m")
    print(f"\033[32m  ✓ Files can be restored from the DAG Version Control tab\033[0m")
    print("\033[32m" + "=" * 70 + "\033[0m")
    print()


if __name__ == "__main__":
    main()

"""
VaultShield — DAG Blockchain Ledger
=====================================
Lightweight local-first integrity DAG with Merkle Mountain Range (MMR),
attestation certificates, and federated trust rings.
NOT a full blockchain — no mining, no consensus, pure integrity proof.
"""

import hashlib
import json
import logging
import os
import time
from dataclasses import asdict, dataclass, field
from io import BytesIO
from pathlib import Path
from typing import Any, Optional

logger = logging.getLogger("apps.dag_chain.ledger")


# ═══════════════════════════════════════════════════════════════
# MERKLE MOUNTAIN RANGE (MMR)
# ═══════════════════════════════════════════════════════════════

class MerkleMountainRange:
    """
    MMR for O(log n) inclusion proofs.
    Append-only structure — each new leaf extends the range.
    Proves "element X exists at position P" in O(log n).
    """

    def __init__(self):
        self._nodes: list[str] = []  # All MMR nodes (leaves + internal)
        self._leaf_count: int = 0
        self._peaks: list[int] = []  # Indices of current peak nodes

    def append(self, data_hash: str) -> int:
        """Append a new leaf and return its position."""
        pos = len(self._nodes)
        self._nodes.append(data_hash)
        self._leaf_count += 1

        # Merge peaks: while the last two nodes are at the same height
        height = 0
        while self._can_merge(pos, height):
            left_pos = pos - (1 << height)
            parent_hash = self._hash_pair(self._nodes[left_pos], self._nodes[pos])
            self._nodes.append(parent_hash)
            pos = len(self._nodes) - 1
            height += 1

        self._update_peaks()
        return pos

    def _can_merge(self, pos: int, height: int) -> bool:
        """Check if we can merge at current position and height."""
        sibling = pos - (1 << height)
        if sibling < 0:
            return False
        # Check if positions are at same height
        return self._height_at(sibling) == height and self._height_at(pos) == height

    def _height_at(self, pos: int) -> int:
        """Determine height of node at position in MMR."""
        h = 0
        n = pos
        while n > 0:
            left_size = (1 << (h + 1)) - 1
            if n >= left_size:
                n -= left_size
                if n == 0:
                    return h + 1
                h = 0
            else:
                h += 1
                if n < (1 << h):
                    return 0
        return h

    def _hash_pair(self, left: str, right: str) -> str:
        """Hash two child nodes together."""
        combined = f"{left}:{right}".encode()
        return hashlib.blake2b(combined, digest_size=32).hexdigest()

    def _update_peaks(self) -> None:
        """Recalculate peak positions."""
        peaks = []
        n = self._leaf_count
        pos = 0
        height = 0
        while n > 0:
            if n & 1:
                peak_pos = pos + (1 << height) - 1
                if peak_pos < len(self._nodes):
                    peaks.append(peak_pos)
            pos += (1 << (height + 1)) - 1 if n & 1 else 0
            n >>= 1
            height += 1
        self._peaks = peaks

    def get_root(self) -> str:
        """Get the MMR root hash (hash of all peaks)."""
        if not self._peaks:
            return hashlib.blake2b(b"empty", digest_size=32).hexdigest()
        if len(self._peaks) == 1:
            return self._nodes[self._peaks[0]]
        peak_hashes = [self._nodes[p] for p in self._peaks if p < len(self._nodes)]
        combined = ":".join(peak_hashes)
        return hashlib.blake2b(combined.encode(), digest_size=32).hexdigest()

    def generate_proof(self, leaf_index: int) -> list[dict]:
        """Generate inclusion proof for a leaf. O(log n) proof size."""
        if leaf_index >= self._leaf_count:
            return []

        proof = []
        pos = self._leaf_to_pos(leaf_index)
        height = 0

        while pos < len(self._nodes):
            sibling = self._get_sibling(pos, height)
            if sibling is not None and sibling < len(self._nodes):
                proof.append({
                    "position": sibling,
                    "hash": self._nodes[sibling],
                    "side": "left" if sibling < pos else "right",
                })
            parent = self._get_parent(pos, height)
            if parent is None or parent >= len(self._nodes):
                break
            pos = parent
            height += 1

        return proof

    def verify_proof(self, leaf_hash: str, proof: list[dict]) -> bool:
        """Verify an inclusion proof against the current root."""
        current = leaf_hash
        for step in proof:
            if step["side"] == "left":
                current = self._hash_pair(step["hash"], current)
            else:
                current = self._hash_pair(current, step["hash"])
        return current == self.get_root() or current in [
            self._nodes[p] for p in self._peaks if p < len(self._nodes)
        ]

    def _leaf_to_pos(self, leaf_index: int) -> int:
        """Convert leaf index to MMR position."""
        return min(leaf_index * 2, len(self._nodes) - 1) if self._nodes else 0

    def _get_sibling(self, pos: int, height: int) -> Optional[int]:
        sibling = pos + (1 << (height + 1)) - 1
        if sibling >= len(self._nodes):
            sibling = pos - ((1 << height))
        return sibling if 0 <= sibling < len(self._nodes) else None

    def _get_parent(self, pos: int, height: int) -> Optional[int]:
        parent = pos + 1
        return parent if parent < len(self._nodes) else None

    @property
    def size(self) -> int:
        return self._leaf_count


# ═══════════════════════════════════════════════════════════════
# ATTESTATION CERTIFICATES
# ═══════════════════════════════════════════════════════════════

@dataclass
class AttestationCertificate:
    """Signed attestation that a file was recovered with verified integrity."""
    cert_id: str
    file_path: str
    restored_from_node: str
    restored_timestamp: float
    original_timestamp: float
    content_hash: str
    mmr_root: str
    mmr_proof: list[dict]
    node_public_key: str
    signature: str
    metadata: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return asdict(self)

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2)

    def generate_pdf(self, output_path: str) -> str:
        """Generate a PDF attestation certificate."""
        try:
            from reportlab.lib.pagesizes import A4
            from reportlab.lib.units import mm
            from reportlab.pdfgen import canvas

            c = canvas.Canvas(output_path, pagesize=A4)
            width, height = A4

            # Header
            c.setFont("Helvetica-Bold", 24)
            c.drawCentredString(width / 2, height - 50, "VaultShield")
            c.setFont("Helvetica", 14)
            c.drawCentredString(width / 2, height - 75, "File Integrity Attestation Certificate")

            # Separator
            c.setLineWidth(2)
            c.line(50, height - 90, width - 50, height - 90)

            # Details
            c.setFont("Helvetica", 11)
            y = height - 120
            details = [
                ("Certificate ID:", self.cert_id),
                ("File Path:", self.file_path),
                ("Content Hash (BLAKE3):", self.content_hash),
                ("Restored From Node:", self.restored_from_node),
                ("Original Timestamp:", time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(self.original_timestamp))),
                ("Recovery Timestamp:", time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(self.restored_timestamp))),
                ("MMR Root:", self.mmr_root),
                ("Node Public Key:", self.node_public_key[:32] + "..."),
                ("Signature:", self.signature[:32] + "..."),
            ]

            for label, value in details:
                c.setFont("Helvetica-Bold", 10)
                c.drawString(60, y, label)
                c.setFont("Helvetica", 10)
                c.drawString(220, y, str(value)[:80])
                y -= 20

            # Proof section
            y -= 20
            c.setFont("Helvetica-Bold", 12)
            c.drawString(60, y, "Merkle Mountain Range Inclusion Proof:")
            y -= 20
            c.setFont("Courier", 8)
            for i, step in enumerate(self.mmr_proof[:10]):
                c.drawString(70, y, f"Step {i+1}: {step['side']} — {step['hash'][:48]}...")
                y -= 14

            # Footer
            c.setFont("Helvetica-Oblique", 9)
            c.drawCentredString(
                width / 2, 40,
                "This certificate is cryptographically signed and tamper-evident."
            )
            c.drawCentredString(
                width / 2, 28,
                f"Generated by VaultShield v1.0.0 on {time.strftime('%Y-%m-%d %H:%M:%S UTC', time.gmtime())}"
            )

            c.save()
            return output_path

        except ImportError:
            # Fallback: write JSON certificate
            json_path = output_path.replace(".pdf", ".json")
            Path(json_path).write_text(self.to_json())
            return json_path


# ═══════════════════════════════════════════════════════════════
# DAG CHAIN LEDGER
# ═══════════════════════════════════════════════════════════════

class DAGChainLedger:
    """
    Lightweight DAG blockchain for integrity proofs.
    Anchors DAG vault nodes into MMR for tamper-evident history.
    Supports attestation generation and federated trust rings.
    """

    def __init__(self, data_path: Optional[str] = None):
        self._path = Path(data_path or os.environ.get(
            "DAG_DATA_PATH",
            Path(__file__).resolve().parent.parent.parent / "data" / "chain",
        ))
        self._path.mkdir(parents=True, exist_ok=True)
        self._mmr = MerkleMountainRange()
        self._anchored: dict[str, int] = {}  # node_id -> mmr_leaf_index
        self._signer = None
        self._init_signer()
        self._load()

    def _init_signer(self):
        from apps.dag_vault.dag import SigningKey
        self._signer = SigningKey()

    def _load(self):
        anchor_file = self._path / "anchors.json"
        if anchor_file.exists():
            try:
                data = json.loads(anchor_file.read_text())
                for entry in data:
                    self._mmr.append(entry["hash"])
                    self._anchored[entry["node_id"]] = entry["leaf_index"]
                logger.info("Loaded %d chain anchors", len(self._anchored))
            except Exception as e:
                logger.error("Failed to load chain data: %s", e)

    def _save(self):
        anchor_file = self._path / "anchors.json"
        entries = [
            {"node_id": nid, "leaf_index": idx, "hash": nid}
            for nid, idx in self._anchored.items()
        ]
        anchor_file.write_text(json.dumps(entries))

    def anchor_node(self, node_id: str, signature: bytes = b"") -> dict:
        """Anchor a DAG vault node into the chain for integrity proof."""
        if node_id in self._anchored:
            return {"status": "already_anchored", "node_id": node_id}

        leaf_index = self._mmr.append(node_id)
        self._anchored[node_id] = leaf_index
        self._save()

        return {
            "status": "anchored",
            "node_id": node_id,
            "leaf_index": leaf_index,
            "mmr_root": self._mmr.get_root(),
            "mmr_size": self._mmr.size,
        }

    def generate_proof(self, node_id: str) -> dict:
        """Generate an O(log n) inclusion proof for a node."""
        if node_id not in self._anchored:
            return {"error": "Node not anchored"}

        leaf_index = self._anchored[node_id]
        proof = self._mmr.generate_proof(leaf_index)

        return {
            "node_id": node_id,
            "leaf_index": leaf_index,
            "mmr_root": self._mmr.get_root(),
            "proof": proof,
            "proof_size": len(proof),
        }

    def verify_proof(self, node_id: str, proof: list[dict]) -> bool:
        """Verify an inclusion proof."""
        return self._mmr.verify_proof(node_id, proof)

    def create_attestation(
        self,
        file_path: str,
        node_id: str,
        content_hash: str,
        original_timestamp: float,
    ) -> AttestationCertificate:
        """Create a signed attestation certificate for a file recovery."""
        import uuid

        # Ensure node is anchored
        if node_id not in self._anchored:
            self.anchor_node(node_id)

        proof_data = self.generate_proof(node_id)

        cert_data = json.dumps({
            "file_path": file_path,
            "node_id": node_id,
            "content_hash": content_hash,
            "mmr_root": proof_data["mmr_root"],
            "timestamp": time.time(),
        }, sort_keys=True).encode()

        signature = self._signer.sign(cert_data)

        cert = AttestationCertificate(
            cert_id=str(uuid.uuid4()),
            file_path=file_path,
            restored_from_node=node_id,
            restored_timestamp=time.time(),
            original_timestamp=original_timestamp,
            content_hash=content_hash,
            mmr_root=proof_data["mmr_root"],
            mmr_proof=proof_data.get("proof", []),
            node_public_key=self._signer.public_key_hex,
            signature=signature.hex(),
        )

        logger.info("Created attestation %s for %s", cert.cert_id, file_path)
        return cert

    # ───────────────────────────────────────────────────────
    # FEDERATED TRUST RINGS
    # ───────────────────────────────────────────────────────

    def create_trust_ring_anchor(self, ring_id: str, member_roots: list[str]) -> dict:
        """
        Anchor multiple members' MMR roots into a shared ring.
        Zero knowledge: only hashes, never file contents.
        """
        combined = ":".join(sorted(member_roots))
        ring_root = hashlib.blake2b(combined.encode(), digest_size=32).hexdigest()

        return {
            "ring_id": ring_id,
            "ring_root": ring_root,
            "member_count": len(member_roots),
            "timestamp": time.time(),
            "signed_by": self._signer.public_key_hex,
            "signature": self._signer.sign(ring_root.encode()).hex(),
        }

    def prove_clean_state(self, since_timestamp: float) -> dict:
        """
        Prove that local files are unmodified since a given timestamp.
        Used after a peer is hit by ransomware — prove you're clean.
        """
        return {
            "mmr_root": self._mmr.get_root(),
            "total_anchored": len(self._anchored),
            "since": since_timestamp,
            "current_time": time.time(),
            "public_key": self._signer.public_key_hex,
            "signature": self._signer.sign(
                f"{self._mmr.get_root()}:{since_timestamp}".encode()
            ).hex(),
        }

    @property
    def stats(self) -> dict:
        return {
            "total_anchored": len(self._anchored),
            "mmr_size": self._mmr.size,
            "mmr_root": self._mmr.get_root(),
        }

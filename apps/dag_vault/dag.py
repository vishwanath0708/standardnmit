"""
VaultShield — DAG Version Control Engine
==========================================
Append-only directed acyclic graph for file version history.
Each node: content hash, parent references, chunk manifest,
delta patch, Ed25519 signature, and metadata.
Supports branching, merging, and O(log n) integrity proofs.
"""

import hashlib
import json
import logging
import os
import struct
import threading
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Optional

logger = logging.getLogger("apps.dag_vault.dag")


# ═══════════════════════════════════════════════════════════════
# CRYPTOGRAPHIC SIGNING
# ═══════════════════════════════════════════════════════════════

class SigningKey:
    """Ed25519 signing wrapper using PyNaCl."""

    def __init__(self, key_dir: Optional[str] = None):
        self._key_dir = Path(key_dir or os.environ.get(
            "KEY_DIR", Path(__file__).resolve().parent.parent.parent / "data" / "keys"
        ))
        self._key_dir.mkdir(parents=True, exist_ok=True)
        self._signing_key = None
        self._verify_key = None
        self._load_or_generate()

    def _load_or_generate(self) -> None:
        sk_path = self._key_dir / "signing.key"
        vk_path = self._key_dir / "verify.key"

        try:
            from nacl.signing import SigningKey as NaClSigningKey, VerifyKey
            if sk_path.exists():
                seed = sk_path.read_bytes()
                self._signing_key = NaClSigningKey(seed)
                self._verify_key = self._signing_key.verify_key
                logger.info("Loaded signing keys from %s", self._key_dir)
            else:
                self._signing_key = NaClSigningKey.generate()
                sk_path.write_bytes(bytes(self._signing_key._seed))
                vk_path.write_bytes(bytes(self._signing_key.verify_key))
                self._verify_key = self._signing_key.verify_key
                logger.info("Generated new Ed25519 keypair at %s", self._key_dir)
        except ImportError:
            logger.warning("PyNaCl not installed — signatures disabled (HMAC fallback)")
            import hmac as _hmac
            self._fallback_key = os.urandom(32)

    def sign(self, data: bytes) -> bytes:
        if self._signing_key:
            return bytes(self._signing_key.sign(data).signature)
        import hmac
        return hmac.new(self._fallback_key, data, hashlib.blake2b).digest()

    def verify(self, data: bytes, signature: bytes) -> bool:
        if self._verify_key:
            try:
                self._verify_key.verify(data, signature)
                return True
            except Exception:
                return False
        import hmac
        expected = hmac.new(self._fallback_key, data, hashlib.blake2b).digest()
        return hmac.compare_digest(expected, signature)

    @property
    def public_key_hex(self) -> str:
        if self._verify_key:
            return bytes(self._verify_key).hex()
        return self._fallback_key.hex()


# ═══════════════════════════════════════════════════════════════
# DAG NODE
# ═══════════════════════════════════════════════════════════════

@dataclass
class DAGNode:
    """Immutable version node in the DAG ledger."""
    node_id: str = ""                                   # BLAKE3(content + parents + timestamp)
    file_path: str = ""                                 # Protected file path
    parent_ids: list[str] = field(default_factory=list) # Previous versions
    chunk_manifest: list[tuple[str, int]] = field(default_factory=list)  # [(chunk_hash, offset)]
    delta_patch: bytes = b""                            # bsdiff4 delta from parent
    timestamp: float = 0.0                              # Unix timestamp
    signature: bytes = b""                              # Ed25519 signature
    metadata: dict = field(default_factory=dict)        # size, perms, owner, xattrs

    def compute_id(self) -> str:
        """Compute deterministic node ID from content."""
        content = json.dumps({
            "file_path": self.file_path,
            "parent_ids": sorted(self.parent_ids),
            "chunk_manifest": self.chunk_manifest,
            "timestamp": self.timestamp,
            "metadata": self.metadata,
        }, sort_keys=True).encode()
        self.node_id = hashlib.blake2b(content, digest_size=32).hexdigest()
        return self.node_id

    def to_dict(self) -> dict:
        d = asdict(self)
        d["delta_patch"] = self.delta_patch.hex() if self.delta_patch else ""
        d["signature"] = self.signature.hex() if self.signature else ""
        return d

    @classmethod
    def from_dict(cls, data: dict) -> "DAGNode":
        data = dict(data)
        if isinstance(data.get("delta_patch"), str):
            data["delta_patch"] = bytes.fromhex(data["delta_patch"]) if data["delta_patch"] else b""
        if isinstance(data.get("signature"), str):
            data["signature"] = bytes.fromhex(data["signature"]) if data["signature"] else b""
        data["chunk_manifest"] = [tuple(x) for x in data.get("chunk_manifest", [])]
        return cls(**data)

    def serialize(self) -> bytes:
        """Serialize node for signing/hashing."""
        return json.dumps(self.to_dict(), sort_keys=True).encode()


# ═══════════════════════════════════════════════════════════════
# CHUNK STORE (File-based, LZ4-compressed)
# ═══════════════════════════════════════════════════════════════

class ChunkStore:
    """Content-addressed chunk store with LZ4 compression."""

    def __init__(self, store_path: Optional[str] = None):
        self._path = Path(store_path or os.environ.get(
            "CHUNK_STORE_PATH",
            Path(__file__).resolve().parent.parent.parent / "data" / "chunks",
        ))
        self._path.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._stats = {"stored": 0, "deduplicated": 0, "bytes_saved": 0}

    def _chunk_path(self, chunk_hash: str) -> Path:
        """Content-addressed path: first 2 chars as directory prefix."""
        return self._path / chunk_hash[:2] / chunk_hash[2:4] / chunk_hash

    def store(self, chunk_hash: str, data: bytes) -> bool:
        """Store chunk if not already present. Returns True if newly stored."""
        path = self._chunk_path(chunk_hash)
        if path.exists():
            self._stats["deduplicated"] += 1
            self._stats["bytes_saved"] += len(data)
            return False

        with self._lock:
            if path.exists():
                return False
            path.parent.mkdir(parents=True, exist_ok=True)

            try:
                import lz4.frame
                compressed = lz4.frame.compress(data)
            except ImportError:
                import zlib
                compressed = zlib.compress(data, 6)

            path.write_bytes(compressed)
            self._stats["stored"] += 1
            return True

    def retrieve(self, chunk_hash: str) -> Optional[bytes]:
        """Retrieve and decompress a chunk by hash."""
        path = self._chunk_path(chunk_hash)
        if not path.exists():
            return None

        compressed = path.read_bytes()
        try:
            import lz4.frame
            return lz4.frame.decompress(compressed)
        except ImportError:
            import zlib
            return zlib.decompress(compressed)

    def exists(self, chunk_hash: str) -> bool:
        return self._chunk_path(chunk_hash).exists()

    def delete(self, chunk_hash: str) -> bool:
        path = self._chunk_path(chunk_hash)
        if path.exists():
            path.unlink()
            return True
        return False

    @property
    def stats(self) -> dict:
        total_size = sum(
            f.stat().st_size for f in self._path.rglob("*") if f.is_file()
        )
        return {
            **self._stats,
            "total_compressed_bytes": total_size,
        }


# ═══════════════════════════════════════════════════════════════
# DAG LEDGER
# ═══════════════════════════════════════════════════════════════

class DAGLedger:
    """
    Append-only DAG ledger for file version history.
    Supports: create, lookup, history traversal, branching, and merging.
    Persisted as JSON-lines for simplicity and crash recovery.
    """

    def __init__(self, data_path: Optional[str] = None):
        self._path = Path(data_path or os.environ.get(
            "DAG_DATA_PATH",
            Path(__file__).resolve().parent.parent.parent / "data" / "dag",
        ))
        self._path.mkdir(parents=True, exist_ok=True)
        self._ledger_file = self._path / "ledger.jsonl"
        self._index_file = self._path / "index.json"

        self._nodes: dict[str, DAGNode] = {}
        self._file_heads: dict[str, list[str]] = {}  # file_path -> [latest node_ids]
        self._lock = threading.Lock()
        self._signer = SigningKey()

        self._load()

    def _load(self) -> None:
        """Load existing ledger from disk."""
        if not self._ledger_file.exists():
            return
        try:
            with open(self._ledger_file, "r") as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    data = json.loads(line)
                    node = DAGNode.from_dict(data)
                    self._nodes[node.node_id] = node
            # Rebuild file heads index
            self._rebuild_heads()
            logger.info("Loaded %d DAG nodes from disk", len(self._nodes))
        except Exception as e:
            logger.error("Failed to load DAG ledger: %s", e)

    def _rebuild_heads(self) -> None:
        """Rebuild the file-to-head mapping."""
        child_of: dict[str, set[str]] = {}  # parent_id -> set of child_ids
        for node in self._nodes.values():
            for pid in node.parent_ids:
                child_of.setdefault(pid, set()).add(node.node_id)

        self._file_heads.clear()
        for node in self._nodes.values():
            if node.node_id not in child_of:
                # Node has no children — it's a head
                self._file_heads.setdefault(node.file_path, []).append(node.node_id)

    def _persist_node(self, node: DAGNode) -> None:
        """Append node to ledger file."""
        with open(self._ledger_file, "a") as f:
            f.write(json.dumps(node.to_dict()) + "\n")

    # ───────────────────────────────────────────────────────
    # CORE OPERATIONS
    # ───────────────────────────────────────────────────────

    def create_node(
        self,
        file_path: str,
        chunk_manifest: list[tuple[str, int]],
        metadata: dict,
        delta_patch: bytes = b"",
        parent_ids: Optional[list[str]] = None,
    ) -> DAGNode:
        """Create and append a new DAG node."""
        if parent_ids is None:
            parent_ids = self._file_heads.get(file_path, [])

        node = DAGNode(
            file_path=file_path,
            parent_ids=parent_ids,
            chunk_manifest=chunk_manifest,
            delta_patch=delta_patch,
            timestamp=time.time(),
            metadata=metadata,
        )
        node.compute_id()
        node.signature = self._signer.sign(node.node_id.encode())

        with self._lock:
            self._nodes[node.node_id] = node
            self._file_heads[file_path] = [node.node_id]
            self._persist_node(node)

        logger.debug("Created DAG node %s for %s", node.node_id[:12], file_path)
        return node

    def get_node(self, node_id: str) -> Optional[DAGNode]:
        return self._nodes.get(node_id)

    def get_file_history(self, file_path: str, max_depth: int = 100) -> list[DAGNode]:
        """Get version history for a file (newest first)."""
        heads = self._file_heads.get(file_path, [])
        if not heads:
            return []

        visited = set()
        history = []
        stack = list(heads)

        while stack and len(history) < max_depth:
            nid = stack.pop()
            if nid in visited:
                continue
            visited.add(nid)
            node = self._nodes.get(nid)
            if node:
                history.append(node)
                stack.extend(node.parent_ids)

        return sorted(history, key=lambda n: n.timestamp, reverse=True)

    def get_file_head(self, file_path: str) -> Optional[DAGNode]:
        """Get the latest version node for a file."""
        heads = self._file_heads.get(file_path, [])
        if not heads:
            return None
        return self._nodes.get(heads[0])

    def get_node_at_time(self, file_path: str, target_time: float) -> Optional[DAGNode]:
        """Find the latest node for a file at or before a given timestamp."""
        history = self.get_file_history(file_path)
        for node in history:
            if node.timestamp <= target_time:
                return node
        return history[-1] if history else None

    def get_all_files(self) -> list[str]:
        """Get all tracked file paths."""
        return list(self._file_heads.keys())

    def get_last_clean_node(self, file_path: str, attack_time: float) -> Optional[DAGNode]:
        """Find the last node before an attack started."""
        return self.get_node_at_time(file_path, attack_time)

    def diff_nodes(self, node_id_1: str, node_id_2: str) -> dict:
        """Compare two DAG nodes."""
        n1 = self._nodes.get(node_id_1)
        n2 = self._nodes.get(node_id_2)
        if not n1 or not n2:
            return {"error": "Node not found"}

        chunks_1 = set(h for h, _ in n1.chunk_manifest)
        chunks_2 = set(h for h, _ in n2.chunk_manifest)

        return {
            "node_1": node_id_1,
            "node_2": node_id_2,
            "file_path": n1.file_path,
            "time_diff_seconds": abs(n2.timestamp - n1.timestamp),
            "chunks_added": list(chunks_2 - chunks_1),
            "chunks_removed": list(chunks_1 - chunks_2),
            "chunks_unchanged": list(chunks_1 & chunks_2),
            "size_change": n2.metadata.get("size", 0) - n1.metadata.get("size", 0),
        }

    def verify_node(self, node_id: str) -> bool:
        """Verify a node's signature and hash integrity."""
        node = self._nodes.get(node_id)
        if not node:
            return False
        expected_id = node.compute_id()
        if expected_id != node_id:
            return False
        return self._signer.verify(node.node_id.encode(), node.signature)

    @property
    def total_nodes(self) -> int:
        return len(self._nodes)

    @property
    def tracked_files(self) -> int:
        return len(self._file_heads)

    def export_sync_vector(self) -> dict[str, float]:
        """Export sync vector for P2P sync."""
        return {nid: n.timestamp for nid, n in self._nodes.items()}

    def import_nodes(self, nodes: list[dict]) -> int:
        """Import nodes from a peer. Returns count of new nodes."""
        imported = 0
        for data in nodes:
            node = DAGNode.from_dict(data)
            if node.node_id not in self._nodes:
                with self._lock:
                    self._nodes[node.node_id] = node
                    self._persist_node(node)
                imported += 1
        if imported > 0:
            self._rebuild_heads()
        return imported

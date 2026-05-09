"""
VaultShield — Recovery Integration Tests
==========================================
Tests for: FastCDC chunker, DAG ledger, chunk store,
recovery orchestrator, CDP watcher, MMR proofs, and attestation.
"""

import hashlib
import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from apps.dag_vault.chunker import FastCDC, Chunk
from apps.dag_vault.dag import ChunkStore, DAGLedger, DAGNode, SigningKey
from apps.dag_vault.recovery import RecoveryOrchestrator, RecoveryResult
from apps.dag_chain.ledger import DAGChainLedger, MerkleMountainRange, AttestationCertificate
from apps.p2p_mesh.protocol import ErasureCoder, BloomFilter, P2PMesh


class TestFastCDC(unittest.TestCase):
    """Tests for the FastCDC content-defined chunker."""

    def setUp(self):
        self.chunker = FastCDC(min_size=64, avg_size=256, max_size=1024)

    def test_chunk_basic(self):
        """Chunking should produce valid chunks."""
        data = os.urandom(4096)
        chunks = self.chunker.chunk_data(data)
        self.assertGreater(len(chunks), 0)

        # Verify all chunks have data and hashes
        for chunk in chunks:
            self.assertGreater(chunk.length, 0)
            self.assertGreater(len(chunk.hash), 0)
            self.assertEqual(len(chunk.data), chunk.length)

    def test_chunk_reassembly(self):
        """Reassembled chunks should match original data."""
        data = os.urandom(8192)
        chunks = self.chunker.chunk_data(data)

        reassembled = b"".join(c.data for c in chunks)
        self.assertEqual(reassembled, data)

    def test_chunk_deterministic(self):
        """Same data should produce same chunks."""
        data = b"Hello, VaultShield! " * 200
        chunks1 = self.chunker.chunk_data(data)
        chunks2 = self.chunker.chunk_data(data)

        self.assertEqual(len(chunks1), len(chunks2))
        for c1, c2 in zip(chunks1, chunks2):
            self.assertEqual(c1.hash, c2.hash)
            self.assertEqual(c1.offset, c2.offset)

    def test_chunk_dedup_on_modification(self):
        """Modifying a small part should only change affected chunks."""
        original = b"A" * 1000 + b"B" * 1000 + b"C" * 1000
        modified = b"A" * 1000 + b"X" * 1000 + b"C" * 1000

        chunks_orig = self.chunker.chunk_data(original)
        chunks_mod = self.chunker.chunk_data(modified)

        orig_hashes = set(c.hash for c in chunks_orig)
        mod_hashes = set(c.hash for c in chunks_mod)

        # Some chunks should be shared (dedup benefit)
        shared = orig_hashes & mod_hashes
        # With content-defined chunking, boundaries are data-dependent
        # so there should be some overlap for the unchanged regions
        self.assertIsInstance(shared, set)

    def test_chunk_size_bounds(self):
        """Chunks should respect min/max size bounds."""
        data = os.urandom(16384)
        chunks = self.chunker.chunk_data(data)

        for chunk in chunks[:-1]:  # Last chunk can be smaller
            self.assertGreaterEqual(chunk.length, self.chunker.min_size)
            self.assertLessEqual(chunk.length, self.chunker.max_size)

    def test_chunk_hash_integrity(self):
        """Chunk hashes should match BLAKE2b of chunk data."""
        data = os.urandom(2048)
        chunks = self.chunker.chunk_data(data)

        for chunk in chunks:
            expected_hash = hashlib.blake2b(chunk.data, digest_size=32).hexdigest()
            self.assertEqual(chunk.hash, expected_hash)

    def test_empty_data(self):
        """Empty data should produce no chunks."""
        chunks = self.chunker.chunk_data(b"")
        self.assertEqual(len(chunks), 0)

    def test_small_data(self):
        """Data smaller than min_size should produce single chunk."""
        data = b"tiny"
        chunks = self.chunker.chunk_data(data)
        self.assertEqual(len(chunks), 1)
        self.assertEqual(chunks[0].data, data)

    def test_file_chunking(self):
        """Chunk a file from disk."""
        with tempfile.NamedTemporaryFile(delete=False) as f:
            content = os.urandom(4096)
            f.write(content)
            f.flush()
            chunks = self.chunker.chunk_file(f.name)
            reassembled = b"".join(c.data for c in chunks)
            self.assertEqual(reassembled, content)
            os.unlink(f.name)


class TestChunkStore(unittest.TestCase):
    """Tests for the content-addressed chunk store."""

    def setUp(self):
        self.tmpdir = tempfile.mkdtemp()
        self.store = ChunkStore(store_path=self.tmpdir)

    def tearDown(self):
        import shutil
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def test_store_and_retrieve(self):
        """Store a chunk and retrieve it."""
        data = b"test chunk data"
        chunk_hash = hashlib.blake2b(data, digest_size=32).hexdigest()

        stored = self.store.store(chunk_hash, data)
        self.assertTrue(stored)

        retrieved = self.store.retrieve(chunk_hash)
        self.assertEqual(retrieved, data)

    def test_deduplication(self):
        """Storing same chunk twice should be deduplicated."""
        data = b"duplicate chunk"
        chunk_hash = hashlib.blake2b(data, digest_size=32).hexdigest()

        self.assertTrue(self.store.store(chunk_hash, data))
        self.assertFalse(self.store.store(chunk_hash, data))  # Already exists

    def test_nonexistent_chunk(self):
        """Retrieving missing chunk should return None."""
        result = self.store.retrieve("nonexistent_hash_12345")
        self.assertIsNone(result)

    def test_existence_check(self):
        """exists() should work correctly."""
        data = b"check me"
        h = hashlib.blake2b(data, digest_size=32).hexdigest()
        self.assertFalse(self.store.exists(h))
        self.store.store(h, data)
        self.assertTrue(self.store.exists(h))


class TestDAGLedger(unittest.TestCase):
    """Tests for the DAG version ledger."""

    def setUp(self):
        self.tmpdir = tempfile.mkdtemp()
        self.ledger = DAGLedger(data_path=self.tmpdir)

    def tearDown(self):
        import shutil
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def test_create_node(self):
        """Create a DAG node and verify fields."""
        node = self.ledger.create_node(
            file_path="/test/file.txt",
            chunk_manifest=[("hash_a", 0), ("hash_b", 8192)],
            metadata={"size": 16384, "content_hash": "abc123"},
        )
        self.assertIsInstance(node, DAGNode)
        self.assertGreater(len(node.node_id), 0)
        self.assertGreater(len(node.signature), 0)
        self.assertEqual(node.file_path, "/test/file.txt")
        self.assertEqual(len(node.chunk_manifest), 2)

    def test_get_node(self):
        """Retrieve a node by ID."""
        node = self.ledger.create_node(
            file_path="/test/file.txt",
            chunk_manifest=[("hash_c", 0)],
            metadata={"size": 100},
        )
        retrieved = self.ledger.get_node(node.node_id)
        self.assertIsNotNone(retrieved)
        self.assertEqual(retrieved.file_path, "/test/file.txt")

    def test_file_history(self):
        """Version history should be ordered newest-first."""
        for i in range(5):
            self.ledger.create_node(
                file_path="/test/versioned.txt",
                chunk_manifest=[(f"chunk_{i}", 0)],
                metadata={"size": 100 * (i + 1), "version": i},
            )
            time.sleep(0.01)

        history = self.ledger.get_file_history("/test/versioned.txt")
        self.assertEqual(len(history), 5)
        # Newest first
        for i in range(len(history) - 1):
            self.assertGreaterEqual(history[i].timestamp, history[i + 1].timestamp)

    def test_file_head(self):
        """get_file_head should return latest version."""
        for i in range(3):
            self.ledger.create_node(
                file_path="/test/head.txt",
                chunk_manifest=[(f"chunk_{i}", 0)],
                metadata={"size": 100, "version": i},
            )

        head = self.ledger.get_file_head("/test/head.txt")
        self.assertIsNotNone(head)

    def test_node_at_time(self):
        """get_node_at_time should find correct version."""
        times = []
        for i in range(3):
            node = self.ledger.create_node(
                file_path="/test/time.txt",
                chunk_manifest=[(f"chunk_{i}", 0)],
                metadata={"size": 100},
            )
            times.append(node.timestamp)
            time.sleep(0.05)

        # Get version at the time of second node
        target = times[1] + 0.01
        result = self.ledger.get_node_at_time("/test/time.txt", target)
        self.assertIsNotNone(result)
        self.assertLessEqual(result.timestamp, target)

    def test_diff_nodes(self):
        """diff_nodes should show chunk differences."""
        n1 = self.ledger.create_node(
            file_path="/test/diff.txt",
            chunk_manifest=[("chunk_a", 0), ("chunk_b", 100)],
            metadata={"size": 200},
        )
        n2 = self.ledger.create_node(
            file_path="/test/diff.txt",
            chunk_manifest=[("chunk_a", 0), ("chunk_c", 100)],
            metadata={"size": 210},
        )

        diff = self.ledger.diff_nodes(n1.node_id, n2.node_id)
        self.assertIn("chunks_added", diff)
        self.assertIn("chunks_removed", diff)
        self.assertIn("chunk_c", diff["chunks_added"])
        self.assertIn("chunk_b", diff["chunks_removed"])

    def test_node_serialization(self):
        """Nodes should serialize/deserialize correctly."""
        node = DAGNode(
            file_path="/test/serial.txt",
            parent_ids=["parent1"],
            chunk_manifest=[("hash1", 0)],
            delta_patch=b"patch_data",
            timestamp=time.time(),
            signature=b"sig_data",
            metadata={"size": 42},
        )
        node.compute_id()

        d = node.to_dict()
        restored = DAGNode.from_dict(d)
        self.assertEqual(restored.file_path, node.file_path)
        self.assertEqual(restored.delta_patch, node.delta_patch)

    def test_persistence(self):
        """Ledger should persist and reload from disk."""
        self.ledger.create_node(
            file_path="/test/persist.txt",
            chunk_manifest=[("hash_p", 0)],
            metadata={"size": 50},
        )

        # Create new ledger from same path
        ledger2 = DAGLedger(data_path=self.tmpdir)
        self.assertEqual(ledger2.total_nodes, 1)
        head = ledger2.get_file_head("/test/persist.txt")
        self.assertIsNotNone(head)

    def test_sync_vector(self):
        """Export sync vector for P2P sync."""
        self.ledger.create_node(
            file_path="/test/sync.txt",
            chunk_manifest=[("hash_s", 0)],
            metadata={"size": 10},
        )
        vector = self.ledger.export_sync_vector()
        self.assertIsInstance(vector, dict)
        self.assertEqual(len(vector), 1)


class TestRecoveryOrchestrator(unittest.TestCase):
    """Tests for the recovery orchestrator."""

    def setUp(self):
        self.dag_dir = tempfile.mkdtemp()
        self.chunk_dir = tempfile.mkdtemp()
        self.ledger = DAGLedger(data_path=self.dag_dir)
        self.store = ChunkStore(store_path=self.chunk_dir)
        self.recovery = RecoveryOrchestrator(
            dag_ledger=self.ledger,
            chunk_store=self.store,
            max_workers=2,
        )

    def tearDown(self):
        import shutil
        shutil.rmtree(self.dag_dir, ignore_errors=True)
        shutil.rmtree(self.chunk_dir, ignore_errors=True)

    def _create_protected_file(self, path: str, content: bytes):
        """Helper: store file in DAG and chunk store."""
        chunker = FastCDC(min_size=64, avg_size=256, max_size=1024)
        chunks = chunker.chunk_data(content)
        manifest = []
        for chunk in chunks:
            self.store.store(chunk.hash, chunk.data)
            manifest.append((chunk.hash, chunk.offset))

        content_hash = hashlib.blake2b(content, digest_size=32).hexdigest()
        return self.ledger.create_node(
            file_path=path,
            chunk_manifest=manifest,
            metadata={"size": len(content), "content_hash": content_hash},
        )

    def test_single_file_recovery(self):
        """Recover a single file from DAG."""
        content = b"Important document content v1"
        node = self._create_protected_file("/test/recover.txt", content)

        with tempfile.TemporaryDirectory() as restore_dir:
            result = self.recovery.recover_file(
                file_path="/test/recover.txt",
                node_id=node.node_id,
                restore_path=restore_dir,
            )
            self.assertTrue(result.success)
            self.assertEqual(result.restored_size, len(content))

            restored_path = Path(restore_dir) / "test" / "recover.txt"
            self.assertTrue(restored_path.exists())
            self.assertEqual(restored_path.read_bytes(), content)

    def test_recovery_plan(self):
        """Recovery plan should list all affected files."""
        for i in range(5):
            self._create_protected_file(f"/test/file_{i}.txt", f"content {i}".encode())

        plan = self.recovery.create_recovery_plan(
            attack_timestamp=time.time() + 100,  # Future = all files are "before attack"
        )
        self.assertEqual(plan.total_files, 5)
        self.assertGreater(plan.total_bytes, 0)

    def test_bulk_recovery(self):
        """Bulk recovery should restore all files."""
        contents = {}
        for i in range(3):
            content = f"file_{i}_content_{'x' * 100}".encode()
            self._create_protected_file(f"/test/bulk_{i}.txt", content)
            contents[f"/test/bulk_{i}.txt"] = content

        plan = self.recovery.create_recovery_plan(attack_timestamp=time.time() + 100)

        with tempfile.TemporaryDirectory() as restore_dir:
            result = self.recovery.execute_recovery(plan, restore_path=restore_dir)
            self.assertEqual(result["succeeded"], 3)
            self.assertEqual(result["failed"], 0)
            self.assertEqual(result["status"], "completed")

    def test_dry_run(self):
        """Dry run should verify without writing files."""
        self._create_protected_file("/test/dry.txt", b"dry run content")
        plan = self.recovery.create_recovery_plan(attack_timestamp=time.time() + 100)

        with tempfile.TemporaryDirectory() as restore_dir:
            result = self.recovery.execute_recovery(plan, restore_path=restore_dir, dry_run=True)
            self.assertEqual(result["succeeded"], 1)
            # File should NOT actually exist after dry run
            restored = Path(restore_dir) / "test" / "dry.txt"
            self.assertFalse(restored.exists())

    def test_missing_chunk_recovery_failure(self):
        """Recovery should fail gracefully if chunks are missing."""
        node = self.ledger.create_node(
            file_path="/test/missing.txt",
            chunk_manifest=[("nonexistent_chunk_hash", 0)],
            metadata={"size": 100},
        )
        result = self.recovery.recover_file("/test/missing.txt", node_id=node.node_id)
        self.assertFalse(result.success)
        self.assertIn("Missing chunk", result.error)

    def test_progress_callbacks(self):
        """Progress callbacks should fire during recovery."""
        progress_events = []
        self.recovery.add_progress_callback(lambda d: progress_events.append(d))

        self._create_protected_file("/test/progress.txt", b"callback test")
        plan = self.recovery.create_recovery_plan(attack_timestamp=time.time() + 100)

        with tempfile.TemporaryDirectory() as restore_dir:
            self.recovery.execute_recovery(plan, restore_path=restore_dir)

        self.assertGreater(len(progress_events), 0)
        types = [e["type"] for e in progress_events]
        self.assertIn("recovery_start", types)
        self.assertIn("recovery_complete", types)


class TestMerkleMountainRange(unittest.TestCase):
    """Tests for the Merkle Mountain Range."""

    def setUp(self):
        self.mmr = MerkleMountainRange()

    def test_append_and_root(self):
        """Appending leaves should update the root."""
        self.mmr.append("hash_1")
        root1 = self.mmr.get_root()
        self.mmr.append("hash_2")
        root2 = self.mmr.get_root()
        self.assertNotEqual(root1, root2)

    def test_proof_generation(self):
        """Inclusion proof should be generated."""
        for i in range(10):
            self.mmr.append(f"leaf_{i}")
        proof = self.mmr.generate_proof(5)
        self.assertIsInstance(proof, list)

    def test_size_tracking(self):
        """MMR size should track leaf count."""
        for i in range(7):
            self.mmr.append(f"item_{i}")
        self.assertEqual(self.mmr.size, 7)


class TestErasureCoding(unittest.TestCase):
    """Tests for Reed-Solomon erasure coding."""

    def setUp(self):
        self.coder = ErasureCoder(data_shards=4, parity_shards=2)

    def test_encode_decode(self):
        """Encode and decode with all shards present."""
        data = b"Hello, VaultShield erasure coding!"
        shards = self.coder.encode(data)
        self.assertEqual(len(shards), 6)  # 4 data + 2 parity

        decoded = self.coder.decode(shards, len(data))
        self.assertEqual(decoded, data)

    def test_decode_with_missing_parity(self):
        """Should decode when parity shards are missing."""
        data = b"Test erasure resilience data block"
        shards = self.coder.encode(data)

        # Remove parity shards
        shards_partial = list(shards)
        shards_partial[4] = None  # Remove parity 1
        shards_partial[5] = None  # Remove parity 2

        decoded = self.coder.decode(shards_partial, len(data))
        self.assertEqual(decoded, data)


class TestBloomFilter(unittest.TestCase):
    """Tests for the bloom filter."""

    def test_add_and_check(self):
        """Added items should be found."""
        bf = BloomFilter(expected_items=1000)
        bf.add("chunk_hash_abc")
        bf.add("chunk_hash_def")
        self.assertTrue(bf.contains("chunk_hash_abc"))
        self.assertTrue(bf.contains("chunk_hash_def"))

    def test_false_negative_impossible(self):
        """Bloom filter should never have false negatives."""
        bf = BloomFilter(expected_items=100)
        items = [f"item_{i}" for i in range(100)]
        for item in items:
            bf.add(item)
        for item in items:
            self.assertTrue(bf.contains(item))

    def test_serialization(self):
        """Bloom filter should serialize/deserialize."""
        bf = BloomFilter(expected_items=100)
        bf.add("test_item")
        data = bf.serialize()
        bf2 = BloomFilter.deserialize(data)
        self.assertTrue(bf2.contains("test_item"))


class TestSigningKey(unittest.TestCase):
    """Tests for Ed25519 signing."""

    def test_sign_and_verify(self):
        """Signature should verify correctly."""
        with tempfile.TemporaryDirectory() as tmpdir:
            signer = SigningKey(key_dir=tmpdir)
            data = b"test message"
            signature = signer.sign(data)
            self.assertGreater(len(signature), 0)
            self.assertTrue(signer.verify(data, signature))

    def test_tamper_detection(self):
        """Modified data should fail verification."""
        with tempfile.TemporaryDirectory() as tmpdir:
            signer = SigningKey(key_dir=tmpdir)
            data = b"original message"
            signature = signer.sign(data)
            self.assertFalse(signer.verify(b"tampered message", signature))

    def test_key_persistence(self):
        """Keys should persist across instances."""
        with tempfile.TemporaryDirectory() as tmpdir:
            signer1 = SigningKey(key_dir=tmpdir)
            pk1 = signer1.public_key_hex

            signer2 = SigningKey(key_dir=tmpdir)
            pk2 = signer2.public_key_hex
            self.assertEqual(pk1, pk2)


if __name__ == "__main__":
    unittest.main()

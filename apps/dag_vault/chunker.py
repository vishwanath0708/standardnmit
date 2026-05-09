"""
VaultShield — FastCDC Content-Defined Chunker
==============================================
Variable-size chunking using the FastCDC algorithm for optimal deduplication.
Content-defined boundaries ensure maximum chunk reuse across file versions.
"""

import hashlib
import logging
from dataclasses import dataclass
from typing import Generator

logger = logging.getLogger("apps.dag_vault.chunker")

# ═══════════════════════════════════════════════════════════════
# FASTCDC PARAMETERS
# ═══════════════════════════════════════════════════════════════

# Gear hash table — 256 random 64-bit values for rolling hash
# Pre-computed for deterministic chunking across all nodes
GEAR_TABLE = [
    0x5C95C078, 0x22408989, 0x2D48A214, 0x12842087, 0x530F8AFB, 0x474536B9,
    0x2963B4F1, 0x44CB738B, 0x4EA7403D, 0x4D606B6E, 0x074EC5D3, 0x3AF39D18,
    0x726C4D6E, 0x1A3E3BBB, 0x289BBD7F, 0x0F434B28, 0x54B21C2C, 0x6DF02E4A,
    0x3C56E3E6, 0x3F5E7214, 0x0F258B3C, 0x05F2B3E3, 0x7E23E2E3, 0x60E2C7E4,
    0x10B0A801, 0x5D1D5AD7, 0x45BBB0D7, 0x02D0D1DA, 0x7CD4C3D9, 0x7D689BB8,
    0x4CA20D09, 0x7F87A80C, 0x52CC7D1C, 0x5AEE4F1E, 0x18B0E7D3, 0x2E3A19BD,
    0x1E07B90A, 0x6C9E4FBB, 0x0C22B19E, 0x1E8C80E3, 0x7A1B1A3C, 0x24F39E5A,
    0x30D70C0C, 0x5994E020, 0x60CFBF22, 0x2A6B0E05, 0x3FE7F622, 0x6ADB6403,
    0x6062F164, 0x7C19E106, 0x6DA4690C, 0x1E7D81B8, 0x24C60B08, 0x32C88E1E,
    0x02B7CC0E, 0x7FB8C8D9, 0x7B97A216, 0x0CFB4DEE, 0x40F4A1CB, 0x40B8F6E0,
    0x31D8C038, 0x289DB914, 0x5F59C4D3, 0x3296DFBF, 0x1B9A050E, 0x0A21D2E0,
    0x544F7830, 0x5D36D508, 0x7CEA0E36, 0x0E85EBC0, 0x6C10A419, 0x5C1D101C,
    0x5DB5CE08, 0x6C6BB3AB, 0x5FCA2E19, 0x5EBB2F10, 0x6130BD04, 0x16C06E18,
    0x3E5B2C31, 0x268B200A, 0x4E2DE0E4, 0x1E37E4BC, 0x4B7B4BB2, 0x5D4D2626,
    0x571C8A20, 0x1D1C2E00, 0x30A71B0E, 0x07CC2307, 0x7C4B6A17, 0x7FE04FA5,
    0x7C2CEC16, 0x6DA2E33E, 0x4C9A0E18, 0x1E02BB27, 0x30F7E7E6, 0x68BCA608,
    0x0F2E4B1E, 0x3DB7C010, 0x0E830BC7, 0x36CA371D, 0x3FA51406, 0x6BC5B810,
    0x5CDEA827, 0x59C67A04, 0x5A08C306, 0x6A9C1C23, 0x62CD0A10, 0x67C0ED1C,
    0x6C3E440A, 0x6B99AE32, 0x33DF1F1A, 0x67B7F016, 0x1B26B73E, 0x72BCC035,
    0x0C4BD00E, 0x0F6DC228, 0x0A1AC31E, 0x6F0D5A27, 0x52488502, 0x2EDB1B19,
    0x54DE100E, 0x6DCD0616, 0x32E01E04, 0x28E8241C, 0x62B7430A, 0x366E2C1E,
    0x6E2F1E1B, 0x37E83C3C, 0x1B0A2024, 0x1DC27212, 0x62A51C10, 0x7E69CF18,
    0x5EFF0D0F, 0x6D8E0F25, 0x37C7D01C, 0x04BEB119, 0x3CB2A536, 0x01E01802,
    0x1D4E7A0D, 0x7EFBBAE3, 0x3E04503B, 0x5EC76839, 0x5CF2A004, 0x4CB3AB16,
    0x3A310E15, 0x6E82F50C, 0x4C7F4C0E, 0x5F4E8604, 0x49CA5E0E, 0x01F4E320,
    0x1D7A6006, 0x41F3BD1E, 0x7C11DA10, 0x7F6E2D0E, 0x5E67A638, 0x65F86D25,
    0x79E70708, 0x3A8EF210, 0x53BEF218, 0x0C3EF43E, 0x47E0E01E, 0x4D8F0E31,
    0x65F08E19, 0x1E7E8B27, 0x1E7C5432, 0x6F7F7A35, 0x41EF1E0D, 0x52FB6436,
    0x5CB7C328, 0x4BCA7C16, 0x0E04701C, 0x3F6DE304, 0x1DC7D804, 0x3F7FB01E,
    0x6D6E3E08, 0x54DA840C, 0x7C28D618, 0x1A4FFC3E, 0x0DEBFE20, 0x4F8ED42E,
    0x3E3E0B0E, 0x54068406, 0x56F00E02, 0x5D2FE404, 0x4BCA3B31, 0x6FC0B011,
    0x03F8EC10, 0x5FF44A21, 0x5DA7F020, 0x71C6E025, 0x7CB7D00E, 0x2AFE7B2B,
    0x5CDB6032, 0x54C88F18, 0x4A5F5C16, 0x00DF5010, 0x1BE6E21E, 0x6F0DF412,
    0x6B3C4404, 0x54E28B06, 0x54F89B03, 0x4E70BA18, 0x5C24B018, 0x6D0E5804,
    0x0EBB2B28, 0x7B4EBC23, 0x02DF7410, 0x35C7B00E, 0x6D8D5B1E, 0x48F8E218,
    0x2ECC5016, 0x0EF78A18, 0x2DDFE00E, 0x6DE3C030, 0x0E9FC804, 0x5DCA0A1E,
    0x7E7A5836, 0x7DAB1C14, 0x3E0D5420, 0x5EFFC00E, 0x1E75BF06, 0x6DA7DE08,
    0x305E2B0D, 0x02E85F10, 0x74F0E710, 0x1DFE8818, 0x1B4F3018, 0x4B184406,
    0x7AB3D610, 0x5D5E0C0E, 0x16A8D016, 0x6DF2D804, 0x4A34E12E, 0x147B603E,
    0x0D67E431, 0x54C88718, 0x5D7FA80E, 0x46D76624, 0x5DEC8D2E, 0x05C7FC18,
    0x37A3A022, 0x7DC9BC0E, 0x7FEFD60E, 0x1D0EFBB5, 0x7CDE8BD4, 0x52CC7B1C,
    0x00BF0803, 0x1DAF5504, 0x62F0E40E, 0x5C0E0210, 0x67BBA50E, 0x5B38BC18,
    0x2BEFC628, 0x4A808C2E, 0x01EB0010, 0x4DD3080E,
]


@dataclass
class Chunk:
    """A content-defined chunk of a file."""
    offset: int
    length: int
    hash: str       # BLAKE3 hash of chunk data
    data: bytes

    def __repr__(self) -> str:
        return f"Chunk(offset={self.offset}, len={self.length}, hash={self.hash[:12]}...)"


class FastCDC:
    """
    FastCDC (Content-Defined Chunking) implementation.
    Uses Gear rolling hash to find natural chunk boundaries.
    Produces variable-size chunks optimized for deduplication.
    """

    def __init__(
        self,
        min_size: int = 2 * 1024,       # 2 KB minimum chunk
        avg_size: int = 8 * 1024,       # 8 KB average chunk
        max_size: int = 64 * 1024,      # 64 KB maximum chunk
    ):
        self.min_size = min_size
        self.avg_size = avg_size
        self.max_size = max_size

        # Masks for Gear hash — control average chunk size
        # More bits in mask = larger average chunk size
        bits = self._log2(avg_size)
        self.mask_s = (1 << (bits + 1)) - 1   # Small mask (easy to match = smaller chunks)
        self.mask_l = (1 << (bits - 1)) - 1   # Large mask (hard to match = larger chunks)

        logger.debug(
            "FastCDC init: min=%d avg=%d max=%d mask_s=%x mask_l=%x",
            min_size, avg_size, max_size, self.mask_s, self.mask_l,
        )

    @staticmethod
    def _log2(n: int) -> int:
        """Integer log2."""
        result = 0
        while n > 1:
            n >>= 1
            result += 1
        return result

    def chunk_data(self, data: bytes) -> list[Chunk]:
        """Split data into content-defined chunks."""
        chunks = []
        offset = 0
        data_len = len(data)

        while offset < data_len:
            remaining = data_len - offset
            if remaining <= self.min_size:
                # Last piece — emit as final chunk
                chunk_data = data[offset:]
                chunk_hash = hashlib.blake2b(chunk_data, digest_size=32).hexdigest()
                chunks.append(Chunk(
                    offset=offset,
                    length=len(chunk_data),
                    hash=chunk_hash,
                    data=chunk_data,
                ))
                break

            # Determine chunk boundary using Gear rolling hash
            boundary = self._find_boundary(data, offset, min(remaining, self.max_size))
            chunk_data = data[offset:offset + boundary]
            chunk_hash = hashlib.blake2b(chunk_data, digest_size=32).hexdigest()

            chunks.append(Chunk(
                offset=offset,
                length=boundary,
                hash=chunk_hash,
                data=chunk_data,
            ))
            offset += boundary

        return chunks

    def _find_boundary(self, data: bytes, offset: int, remaining: int) -> int:
        """
        Find the next chunk boundary using Gear rolling hash.
        Uses two-phase approach:
          Phase 1 (min..avg): use mask_s (easy match → favor small chunks)
          Phase 2 (avg..max): use mask_l (hard match → allow larger chunks)
        This produces chunks normally distributed around avg_size.
        """
        if remaining <= self.min_size:
            return remaining

        fp = 0  # Gear fingerprint

        # Phase 1: from min_size to avg_size, use small mask
        i = self.min_size
        target1 = min(self.avg_size, remaining)
        while i < target1:
            byte = data[offset + i]
            fp = ((fp << 1) + GEAR_TABLE[byte % len(GEAR_TABLE)]) & 0xFFFFFFFFFFFFFFFF
            if (fp & self.mask_s) == 0:
                return i + 1
            i += 1

        # Phase 2: from avg_size to max_size, use large mask
        target2 = min(self.max_size, remaining)
        while i < target2:
            byte = data[offset + i]
            fp = ((fp << 1) + GEAR_TABLE[byte % len(GEAR_TABLE)]) & 0xFFFFFFFFFFFFFFFF
            if (fp & self.mask_l) == 0:
                return i + 1
            i += 1

        return i

    def chunk_file(self, file_path: str) -> list[Chunk]:
        """Read and chunk an entire file."""
        with open(file_path, "rb") as f:
            data = f.read()
        return self.chunk_data(data)

    def chunk_file_streaming(self, file_path: str, buffer_size: int = 1024 * 1024) -> Generator[Chunk, None, None]:
        """Stream-chunk a file without loading it entirely into memory."""
        with open(file_path, "rb") as f:
            global_offset = 0
            carry = b""
            while True:
                raw = f.read(buffer_size)
                if not raw and not carry:
                    break
                buf = carry + raw
                if not raw:
                    # Final chunk
                    h = hashlib.blake2b(buf, digest_size=32).hexdigest()
                    yield Chunk(offset=global_offset, length=len(buf), hash=h, data=buf)
                    break

                chunks = self.chunk_data(buf)
                if not chunks:
                    carry = buf
                    continue

                # Yield all chunks except possibly the last (it may be incomplete)
                for chunk in chunks[:-1]:
                    chunk.offset = global_offset
                    global_offset += chunk.length
                    yield chunk

                last = chunks[-1]
                if raw:
                    # Keep last chunk as carry — boundary might extend into next read
                    carry = last.data
                else:
                    last.offset = global_offset
                    yield last

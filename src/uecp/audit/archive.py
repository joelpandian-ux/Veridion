"""Sealed audit archive: WORM segments in S3 Object Lock (or a local folder).

The hash chain in Postgres is tamper-evident, but whoever runs the database
can still drop the table. Sealing copies the chain, in order, into
write-once storage that nobody (not even the bucket owner, in COMPLIANCE
mode) can overwrite or delete before the retention date.

Each segment is one JSON object holding a run of consecutive entries and a
manifest that the control plane signs with its Ed25519 key:

* ``first_seq`` / ``last_seq`` and ``anchor_prev_hash``: the entry hash the
  segment chains from (genesis for the first segment);
* the Merkle root over the segment's entry hashes;
* ``previous_segment_sha256``: the hash of the previous segment object, so
  segments also form a chain and a missing segment shows up;
* ``retain_until``: the Object Lock retention date applied to the object.

``verify_archive`` re-checks everything offline from the archive alone.
"""

from __future__ import annotations

import hashlib
import json
import os
import stat
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Protocol
from urllib.parse import urlparse

from uecp.audit.export import verify_segment
from uecp.audit.vault import GENESIS_HASH, AuditVault, merkle_root
from uecp.compiler.signing import TenantSigners, verify

SEGMENT_FORMAT = "uecp.audit-segment.v1"
DEFAULT_RETENTION = timedelta(days=7 * 365)  # SOX-style seven years


class ArchiveError(RuntimeError):
    pass


class ArchiveSink(Protocol):
    def put(self, key: str, body: bytes, retain_until: datetime) -> None: ...

    def keys(self, prefix: str) -> list[str]: ...

    def get(self, key: str) -> bytes: ...

    def describe(self) -> dict[str, Any]: ...


def segment_key(tenant_id: str, first_seq: int, last_seq: int) -> str:
    return f"{tenant_id}/{first_seq:012d}-{last_seq:012d}.json"


# -------------------------------------------------------------------- sinks
class FileSink:
    """Local folder; files are made read-only and never overwritten (dev/on-prem NAS)."""

    def __init__(self, root: Path) -> None:
        self.root = root

    def put(self, key: str, body: bytes, retain_until: datetime) -> None:
        path = self.root / key
        path.parent.mkdir(parents=True, exist_ok=True)
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o444)
        except FileExistsError as exc:
            raise ArchiveError(f"segment {key} already exists (write-once)") from exc
        with os.fdopen(fd, "wb") as f:
            f.write(body)
        os.chmod(path, stat.S_IRUSR | stat.S_IRGRP | stat.S_IROTH)

    def keys(self, prefix: str) -> list[str]:
        base = self.root / prefix
        if not base.is_dir():
            return []
        return sorted(f"{prefix}/{p.name}" for p in base.glob("*.json"))

    def get(self, key: str) -> bytes:
        return (self.root / key).read_bytes()

    def describe(self) -> dict[str, Any]:
        return {"kind": "file", "root": str(self.root), "worm": "read-only files"}


class S3ObjectLockSink:
    """S3 bucket with Object Lock enabled. Refuses to run against a bucket without it."""

    def __init__(
        self,
        bucket: str,
        prefix: str = "",
        mode: str = "COMPLIANCE",
        client: Any = None,
        check_bucket: bool = True,
    ) -> None:
        if mode not in ("COMPLIANCE", "GOVERNANCE"):
            raise ArchiveError("Object Lock mode must be COMPLIANCE or GOVERNANCE")
        if client is None:
            import boto3  # type: ignore[import-untyped]  # S3 archive sink

            client = boto3.client("s3")
        self.s3 = client
        self.bucket, self.prefix, self.mode = bucket, prefix.strip("/"), mode
        if check_bucket:
            from botocore.exceptions import ClientError  # type: ignore[import-untyped]

            try:
                cfg = self.s3.get_object_lock_configuration(Bucket=bucket)
            except ClientError as exc:
                # S3 answers with an error, not an empty configuration, when it is off.
                if exc.response["Error"]["Code"] != "ObjectLockConfigurationNotFoundError":
                    raise
                cfg = {}
            if cfg.get("ObjectLockConfiguration", {}).get("ObjectLockEnabled") != "Enabled":
                raise ArchiveError(f"bucket {bucket} does not have Object Lock enabled")

    def _k(self, key: str) -> str:
        return f"{self.prefix}/{key}" if self.prefix else key

    def put(self, key: str, body: bytes, retain_until: datetime) -> None:
        self.s3.put_object(
            Bucket=self.bucket,
            Key=self._k(key),
            Body=body,
            ContentType="application/json",
            ChecksumAlgorithm="SHA256",
            ObjectLockMode=self.mode,
            ObjectLockRetainUntilDate=retain_until,
            IfNoneMatch="*",
        )

    def keys(self, prefix: str) -> list[str]:
        out: list[str] = []
        token: str | None = None
        while True:
            kw: dict[str, Any] = {"Bucket": self.bucket, "Prefix": self._k(prefix) + "/"}
            if token:
                kw["ContinuationToken"] = token
            r = self.s3.list_objects_v2(**kw)
            strip = len(self.prefix) + 1 if self.prefix else 0
            out.extend(o["Key"][strip:] for o in r.get("Contents", []))
            if not r.get("IsTruncated"):
                return sorted(out)
            token = r["NextContinuationToken"]

    def get(self, key: str) -> bytes:
        body: bytes = self.s3.get_object(Bucket=self.bucket, Key=self._k(key))["Body"].read()
        return body

    def describe(self) -> dict[str, Any]:
        return {
            "kind": "s3",
            "bucket": self.bucket,
            "prefix": self.prefix,
            "worm": f"S3 Object Lock ({self.mode})",
        }


def sink_from_uri(uri: str, client: Any = None) -> ArchiveSink:
    """``s3://bucket/prefix`` or ``file:///var/lib/uecp/archive``."""
    u = urlparse(uri)
    if u.scheme == "s3":
        mode = os.environ.get("UECP_ARCHIVE_LOCK_MODE", "COMPLIANCE")
        return S3ObjectLockSink(u.netloc, u.path, mode=mode, client=client)
    if u.scheme == "file":
        return FileSink(Path(u.path))
    raise ArchiveError(f"unsupported archive URI {uri!r}")


# ----------------------------------------------------------------- archiver
def _sha(body: bytes) -> str:
    return "sha256:" + hashlib.sha256(body).hexdigest()


class AuditArchiver:
    def __init__(
        self,
        vault: AuditVault,
        signer: TenantSigners,
        sink: ArchiveSink,
        retention: timedelta = DEFAULT_RETENTION,
        max_entries: int = 5000,
    ) -> None:
        self.vault, self.signer, self.sink = vault, signer, sink
        self.retention, self.max_entries = retention, max_entries

    def _last(self, tenant_id: str) -> tuple[dict[str, Any], str] | None:
        keys = self.sink.keys(tenant_id)
        if not keys:
            return None
        body = self.sink.get(keys[-1])
        seg: dict[str, Any] = json.loads(body)
        return seg["manifest"], _sha(body)

    def seal(self, tenant_id: str, now: datetime | None = None) -> list[dict[str, Any]]:
        """Seal every entry not yet archived, in segments of ``max_entries``."""
        now = now or datetime.now(UTC)
        chain = self.vault.entries(tenant_id)
        sealed: list[dict[str, Any]] = []
        last = self._last(tenant_id)
        next_seq = last[0]["last_seq"] + 1 if last else 1
        prev_seg_hash = last[1] if last else None
        if last:
            # The chain we are about to extend must be the one already sealed.
            idx = last[0]["last_seq"] - 1
            if idx >= len(chain) or chain[idx].entry_hash != last[0]["last_entry_hash"]:
                raise ArchiveError(
                    f"live chain no longer matches sealed seq {last[0]['last_seq']}: "
                    "history was rewritten after archiving"
                )
        pending = [e for e in chain if e.seq >= next_seq]
        for i in range(0, len(pending), self.max_entries):
            window = pending[i : i + self.max_entries]
            retain = now + self.retention
            manifest = {
                "format": SEGMENT_FORMAT,
                "tenant_id": tenant_id,
                "first_seq": window[0].seq,
                "last_seq": window[-1].seq,
                "entries": len(window),
                "anchor_prev_hash": window[0].prev_hash,
                "last_entry_hash": window[-1].entry_hash,
                "merkle_root": merkle_root([e.entry_hash for e in window]),
                "previous_segment_sha256": prev_seg_hash,
                "sealed_at": now.isoformat(timespec="seconds"),
                "retain_until": retain.isoformat(timespec="seconds"),
            }
            body = json.dumps(
                {
                    "manifest": manifest,
                    "signature": self.signer.for_tenant(tenant_id).sign(manifest),
                    "entries": [e.to_dict() for e in window],
                },
                sort_keys=True,
                separators=(",", ":"),
            ).encode()
            key = segment_key(tenant_id, window[0].seq, window[-1].seq)
            self.sink.put(key, body, retain)
            prev_seg_hash = _sha(body)
            sealed.append({"key": key, "sha256": prev_seg_hash, **manifest})
        return sealed


def verify_archive(sink: ArchiveSink, tenant_id: str, public_key_pem: str) -> dict[str, Any]:
    """Walk every sealed segment; report the first problem, if any."""
    problems: list[str] = []
    prev_hash, prev_seg, expected = GENESIS_HASH, None, 1
    segments = []
    for key in sink.keys(tenant_id):
        body = sink.get(key)
        seg = json.loads(body)
        m, entries = seg.get("manifest", {}), seg.get("entries", [])
        where = f"segment {key}"
        if seg.get("signature", {}).get("signed") != m or not verify(
            seg["signature"], public_key_pem
        ):
            problems.append(f"{where}: signature does not verify")
        if m.get("first_seq") != expected:
            problems.append(f"{where}: starts at seq {m.get('first_seq')}, expected {expected}")
        if m.get("anchor_prev_hash") != prev_hash:
            problems.append(f"{where}: does not chain from the previous segment")
        if m.get("previous_segment_sha256") != prev_seg:
            problems.append(f"{where}: previous segment hash does not match")
        if problem := verify_segment(entries, str(m.get("anchor_prev_hash"))):
            problems.append(f"{where}: {problem}")
        if merkle_root([e["entry_hash"] for e in entries]) != m.get("merkle_root"):
            problems.append(f"{where}: Merkle root does not match")
        if entries and entries[-1]["entry_hash"] != m.get("last_entry_hash"):
            problems.append(f"{where}: last entry hash differs from manifest")
        segments.append(
            {
                "key": key,
                **{
                    k: m.get(k)
                    for k in (
                        "first_seq",
                        "last_seq",
                        "entries",
                        "merkle_root",
                        "sealed_at",
                        "retain_until",
                    )
                },
            }
        )
        prev_hash = m.get("last_entry_hash", "")
        prev_seg = _sha(body)
        expected = int(m.get("last_seq", 0)) + 1
    return {
        "tenant_id": tenant_id,
        "segments": segments,
        "sealed_through_seq": expected - 1,
        "intact": not problems,
        "problems": problems,
    }

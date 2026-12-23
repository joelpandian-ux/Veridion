"""Phase 5: sealed audit archive (S3 Object Lock WORM segments)."""

from __future__ import annotations

import io
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from botocore.exceptions import ClientError
from conftest import TEST_SECRET, bearer
from fastapi.testclient import TestClient

from uecp.api.app import create_app
from uecp.audit import InMemoryAuditVault
from uecp.audit.archive import (
    ArchiveError,
    AuditArchiver,
    FileSink,
    S3ObjectLockSink,
    verify_archive,
)
from uecp.compiler.signing import PolicySigner
from uecp.config import Settings

ROOT = Path(__file__).resolve().parents[1]
T = "tnt_global_mfg_retail_01"


class FakeS3:
    """Enough of S3 to check what we send: Object Lock headers, write-once, listing."""

    def __init__(self, lock: bool = True) -> None:
        self.objects: dict[str, dict[str, Any]] = {}
        self.lock = lock

    def get_object_lock_configuration(self, Bucket: str) -> dict[str, Any]:  # noqa: N803
        if not self.lock:
            code = "ObjectLockConfigurationNotFoundError"
            raise ClientError({"Error": {"Code": code}}, "GetObjectLockConfiguration")
        return {"ObjectLockConfiguration": {"ObjectLockEnabled": "Enabled"}}

    def put_object(self, **kw: Any) -> dict[str, Any]:
        assert kw["ObjectLockMode"] in ("COMPLIANCE", "GOVERNANCE")
        assert isinstance(kw["ObjectLockRetainUntilDate"], datetime)
        assert kw["ChecksumAlgorithm"] == "SHA256" and kw["IfNoneMatch"] == "*"
        if kw["Key"] in self.objects:
            raise RuntimeError("PreconditionFailed")
        self.objects[kw["Key"]] = kw
        return {}

    def list_objects_v2(self, **kw: Any) -> dict[str, Any]:
        keys = sorted(k for k in self.objects if k.startswith(kw["Prefix"]))
        start = int(kw.get("ContinuationToken", 0))
        page = keys[start : start + 2]  # tiny pages to exercise pagination
        more = start + 2 < len(keys)
        out: dict[str, Any] = {"Contents": [{"Key": k} for k in page], "IsTruncated": more}
        if more:
            out["NextContinuationToken"] = str(start + 2)
        return out

    def get_object(self, Bucket: str, Key: str) -> dict[str, Any]:  # noqa: N803
        return {"Body": io.BytesIO(self.objects[Key]["Body"])}


def _vault(n: int) -> InMemoryAuditVault:
    v = InMemoryAuditVault()
    for i in range(n):
        v.append(T, "firewall.evaluation", f"ev_{i}", {"i": i, "response": {"decision": "ALLOW"}})
    return v


def test_s3_segments_chain_and_verify() -> None:
    s3, signer, vault = FakeS3(), PolicySigner(), _vault(7)
    sink = S3ObjectLockSink("audit-bucket", "uecp/prod", client=s3)
    arch = AuditArchiver(vault, signer, sink, retention=timedelta(days=10), max_entries=3)
    now = datetime(2026, 12, 17, tzinfo=UTC)
    sealed = arch.seal(T, now=now)
    assert [(s["first_seq"], s["last_seq"]) for s in sealed] == [(1, 3), (4, 6), (7, 7)]
    obj = s3.objects[f"uecp/prod/{T}/000000000001-000000000003.json"]
    assert obj["ObjectLockMode"] == "COMPLIANCE"
    assert obj["ObjectLockRetainUntilDate"] == now + timedelta(days=10)

    assert arch.seal(T) == []  # nothing new
    for i in range(2):
        vault.append(T, "edge.heartbeat", "e", {"i": i})
    (more,) = arch.seal(T)
    assert (more["first_seq"], more["last_seq"]) == (8, 9)

    report = verify_archive(sink, T, signer.public_key_pem)
    assert report["intact"], report["problems"]
    assert report["sealed_through_seq"] == 9 and len(report["segments"]) == 4
    assert verify_archive(sink, T, PolicySigner().public_key_pem)["intact"] is False


def test_bucket_without_object_lock_is_refused() -> None:
    with pytest.raises(ArchiveError, match="Object Lock"):
        S3ObjectLockSink("plain-bucket", client=FakeS3(lock=False))


def test_tampering_and_gaps_are_detected(tmp_path: Path) -> None:
    signer, vault = PolicySigner(), _vault(6)
    sink = FileSink(tmp_path)
    AuditArchiver(vault, signer, sink, max_entries=2).seal(T)
    keys = sink.keys(T)
    assert len(keys) == 3
    with pytest.raises(ArchiveError, match="write-once"):
        sink.put(keys[0], b"{}", datetime.now(UTC))

    # Someone with root swaps a payload in the middle segment.
    mid = tmp_path / keys[1]
    seg = json.loads(mid.read_text())
    seg["entries"][0]["payload"]["i"] = 999
    mid.chmod(0o644)
    mid.write_text(json.dumps(seg))
    problems = verify_archive(sink, T, signer.public_key_pem)["problems"]
    assert any("payload was altered" in p for p in problems)
    # ...and the next segment no longer matches the previous segment's hash.
    assert any("previous segment hash" in p for p in problems)

    # Deleting a segment leaves a gap.
    mid.unlink()
    problems = verify_archive(sink, T, signer.public_key_pem)["problems"]
    assert any("expected 3" in p for p in problems)


def test_rewritten_live_chain_is_refused(tmp_path: Path) -> None:
    signer, vault = PolicySigner(), _vault(3)
    sink = FileSink(tmp_path)
    AuditArchiver(vault, signer, sink).seal(T)
    rewritten = InMemoryAuditVault()
    for i in range(4):
        rewritten.append(T, "firewall.evaluation", f"ev_{i}", {"i": i, "forged": True})
    with pytest.raises(ArchiveError, match="rewritten"):
        AuditArchiver(rewritten, signer, sink).seal(T)


def test_archive_api(opa_url: str, tmp_path: Path) -> None:
    s = Settings(
        opa_url=opa_url,
        database_url=None,
        policy_dir=ROOT / "policies",
        auth_secret=TEST_SECRET,
        archive_uri=f"file://{tmp_path}",
    )
    vault = _vault(4)
    client = TestClient(create_app(s, vault=vault))
    admin, viewer = bearer(["admin"]), bearer(["viewer"])
    assert client.post("/v1/audit/archive/seal", headers=viewer).status_code == 403
    r = client.post("/v1/audit/archive/seal", headers=admin)
    assert r.status_code == 200 and r.json()["sealed"][0]["last_seq"] == 4
    vault.append(T, "x", "y", {})
    report = client.get("/v1/audit/archive", headers=viewer).json()
    assert report["intact"] and report["sealed_through_seq"] == 4 and report["unsealed"] == 1
    no_archive = TestClient(
        create_app(
            Settings(
                opa_url=opa_url,
                database_url=None,
                policy_dir=ROOT / "policies",
                auth_secret=TEST_SECRET,
            )
        )
    )
    assert no_archive.get("/v1/audit/archive", headers=viewer).status_code == 404

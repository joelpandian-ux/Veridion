"""Sealed audit archive against a real S3 server with Object Lock.

VersityGW implements the S3 API, so this proves the requests are valid and that
a locked segment can't be deleted or replaced. AWS itself still needs a live run.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from botocore.exceptions import ClientError

from uecp.audit import InMemoryAuditVault
from uecp.audit.archive import ArchiveError, AuditArchiver, S3ObjectLockSink, verify_archive
from uecp.compiler.signing import PolicySigner

T = "tnt_integration_01"


@pytest.fixture
def bucket(s3: Any) -> str:
    name = f"uecp-{uuid.uuid4().hex[:10]}"
    s3.create_bucket(Bucket=name, ObjectLockEnabledForBucket=True)
    return name


def _sealed(s3: Any, bucket: str) -> tuple[S3ObjectLockSink, PolicySigner, AuditArchiver]:
    vault, signer = InMemoryAuditVault(), PolicySigner()
    for i in range(7):
        vault.append(T, "TEST", f"ref-{i}", {"n": i})
    sink = S3ObjectLockSink(bucket, "audit", client=s3)
    archiver = AuditArchiver(vault, signer, sink, retention=timedelta(days=1), max_entries=3)
    assert len(archiver.seal(T)) == 3
    return sink, signer, archiver


def test_seal_and_verify_round_trip(s3: Any, bucket: str) -> None:
    sink, signer, archiver = _sealed(s3, bucket)
    report = verify_archive(sink, T, signer.public_key_pem)
    assert report["intact"], report["problems"]
    assert report["sealed_through_seq"] == 7
    assert archiver.seal(T) == []


def test_a_sealed_segment_cannot_be_deleted_replaced_or_unlocked(s3: Any, bucket: str) -> None:
    sink, signer, _ = _sealed(s3, bucket)
    key = f"audit/{sink.keys(T)[0]}"
    head = s3.head_object(Bucket=bucket, Key=key)
    assert head["ObjectLockMode"] == "COMPLIANCE"
    version = head["VersionId"]

    with pytest.raises(ClientError):
        s3.delete_object(Bucket=bucket, Key=key, VersionId=version)
    with pytest.raises(ClientError):
        s3.delete_object(Bucket=bucket, Key=key, VersionId=version, BypassGovernanceRetention=True)
    with pytest.raises(ClientError):
        s3.put_object_retention(
            Bucket=bucket,
            Key=key,
            VersionId=version,
            Retention={"Mode": "COMPLIANCE", "RetainUntilDate": datetime.now(UTC)},
        )
    with pytest.raises(ClientError):
        sink.put(sink.keys(T)[0], b"{}", datetime.now(UTC) + timedelta(days=1))
    assert verify_archive(sink, T, signer.public_key_pem)["intact"]


def test_a_bucket_without_object_lock_is_refused(s3: Any) -> None:
    name = f"uecp-{uuid.uuid4().hex[:10]}"
    s3.create_bucket(Bucket=name)
    with pytest.raises(ArchiveError, match="Object Lock"):
        S3ObjectLockSink(name, client=s3)

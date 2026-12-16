from uecp.ids import prefixed, uuid7


def test_uuid7_version_and_variant() -> None:
    u = uuid7()
    assert u.version == 7
    assert u.variant == "specified in RFC 4122"


def test_uuid7_is_time_ordered() -> None:
    assert uuid7(1_700_000_000_000) < uuid7(1_700_000_000_001)


def test_prefixed() -> None:
    assert prefixed("eval").startswith("eval_")

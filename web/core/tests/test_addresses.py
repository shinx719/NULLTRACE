"""Политика наборов DNS и адресов (T-036; У2, У3, REQ-211). Адреса — только данные теста:
ни разрешения имён, ни соединений здесь нет."""

from __future__ import annotations

import inspect

import pytest

from nulltrace_webcore.addresses import (
    AddressError,
    AddressReason,
    Answer,
    AnswerStatus,
    evaluate,
    require_unchanged,
)

HOST = ("172.17.0.1", "11.22.33.99", "2a00:1111::99")
OK, NODATA = AnswerStatus.OK, AnswerStatus.NODATA
NONE = Answer(NODATA)


def ok(*addresses: str) -> Answer:
    return Answer(OK, addresses)


def refused(a: Answer, aaaa: Answer, host: tuple[str, ...] = HOST) -> AddressReason:
    with pytest.raises(AddressError) as err:
        evaluate(a, aaaa, host)
    assert str(err.value) == err.value.reason.value  # адреса в сообщении нет
    return err.value.reason


def test_allowed_set_pins_lowest_ipv4() -> None:
    result = evaluate(ok("99.1.1.1", "11.22.33.44", "9.200.1.1"), ok("2a00:1111::1"), HOST)
    assert str(result.pinned) == "9.200.1.1"  # численно, а не по строке
    assert str(evaluate(ok("11.22.33.44"), NONE, HOST).pinned) == "11.22.33.44"


@pytest.mark.parametrize(
    "address",
    [
        "0.0.0.0", "10.1.2.3",  # noqa: S104 - проверяемый адрес, не привязка
        "100.64.0.1", "100.127.255.255", "127.0.0.1", "169.254.169.254",
        "172.16.0.1", "172.31.255.255", "192.0.0.1", "192.0.0.9", "192.0.0.10", "192.0.2.1",
        "192.31.196.1", "192.52.193.1", "192.88.99.1", "192.168.1.1", "192.175.48.1", "198.18.0.1",
        "198.19.255.255", "198.51.100.1", "203.0.113.10", "224.0.0.1", "239.255.255.255",
        "240.0.0.1", "255.255.255.255", "11.22.33.99",
    ],
)  # fmt: skip
def test_forbidden_ipv4(address: str) -> None:
    assert refused(ok(address), NONE) is AddressReason.ADDRESS_FORBIDDEN
    assert refused(ok("11.22.33.44", address), NONE) is AddressReason.ADDRESS_FORBIDDEN


@pytest.mark.parametrize(
    "address",
    [
        "::", "::1", "::ffff:11.22.33.44", "::ffff:b16:212c", "64:ff9b::b16:212c", "64:ff9b:1::1",
        "100::1", "2001::1",
        "2001:2::1", "2001:20::1", "2001:db8::1", "2002:b16:212c::1", "2620:4f:8000::1",
        "3fff::1", "5f00::1", "fc00::1", "fd12::1", "fe80::1", "fe80::1%eth0", "ff02::1",
        "2a00:1111::99", "2a00:1111::1%eth0",
    ],
)  # fmt: skip
def test_forbidden_ipv6_refuses_whole_answer(address: str) -> None:
    assert refused(ok("11.22.33.44"), ok(address)) is AddressReason.ADDRESS_FORBIDDEN
    mixed = ok("2a00:1111::1", address)
    assert refused(ok("11.22.33.44"), mixed) is AddressReason.ADDRESS_FORBIDDEN


@pytest.mark.parametrize("address", ["9.255.255.255", "11.0.0.0", "100.63.255.255", "100.128.0.0",
                                     "172.15.255.255", "172.32.0.0", "198.17.255.255",
                                     "198.20.0.0", "223.255.255.255"])  # fmt: skip
def test_neighbours_of_forbidden_networks_pass(address: str) -> None:
    assert str(evaluate(ok(address), NONE, HOST).pinned) == address


@pytest.mark.parametrize(
    "bad",
    [
        Answer(AnswerStatus.ERROR), Answer(AnswerStatus.EMPTY), Answer(AnswerStatus.TIMEOUT),
        Answer(AnswerStatus.TRUNCATED), Answer(AnswerStatus.TRUNCATED, ("11.22.33.44",)),
        Answer(AnswerStatus.AMBIGUOUS), Answer(OK), Answer(NODATA, ("11.22.33.44",)),
        ok("not-an-address"), ok("011.22.33.44"), ok("11.22.33"), ok("0x0b.22.33.44"),
        ok("11.22.33.44 "), ok("2A00:1111::1"), ok("2a00:1111:0::1"),
        ok(*(f"11.22.{i}.1" for i in range(65))),
    ],
)  # fmt: skip
def test_unusable_answer_is_refused_for_both_types(bad: Answer) -> None:
    assert refused(bad, NONE) is AddressReason.ANSWER_INVALID
    assert refused(ok("11.22.33.44"), bad) is AddressReason.ANSWER_INVALID


def test_wrong_family_missing_ipv4_and_unknown_host() -> None:
    assert refused(ok("2a00:1111::1"), NONE) is AddressReason.ANSWER_INVALID
    assert refused(ok("11.22.33.44"), ok("11.22.33.44")) is AddressReason.ANSWER_INVALID
    assert refused(NONE, ok("2a00:1111::1")) is AddressReason.NO_IPV4
    assert refused(NONE, NONE) is AddressReason.NO_IPV4
    assert refused(ok("11.22.33.44"), NONE, ()) is AddressReason.HOST_ADDRESSES_UNKNOWN


@pytest.mark.parametrize("host", ["::ffff:11.22.33.44", "::ffff:b16:212c"])
def test_mapped_host_address_does_not_hide_ipv4(host: str) -> None:
    """Обе записи одного адреса: `str()` выбирает её по-разному в версиях Python 3.12."""
    assert refused(ok("11.22.33.44"), NONE, (host,)) is AddressReason.ADDRESS_FORBIDDEN


def test_comparison_before_and_after() -> None:
    a, aaaa = ok("11.22.33.44", "11.22.33.45"), ok("2a00:1111::1", "2a00:1111::2")
    before = evaluate(a, aaaa, HOST)
    reordered = ok("11.22.33.45", "11.22.33.44"), ok("2a00:1111::2", "2a00:1111::1")
    require_unchanged(before, *reordered, HOST)
    for a2, aaaa2 in (
        (ok("11.22.33.44"), aaaa),  # закреплённый адрес остался, набор другой
        (ok("11.22.33.44", "11.22.33.45", "11.22.33.46"), aaaa),
        (ok("11.22.33.44", "11.22.33.46"), aaaa),
        (a, ok("2a00:1111::1")),
        (a, NONE),
        (a, ok("2a00:1111::1", "2a00:1111::3")),
    ):
        with pytest.raises(AddressError) as err:
            require_unchanged(before, a2, aaaa2, HOST)
        assert err.value.reason is AddressReason.ADDRESS_CHANGED
    with pytest.raises(AddressError) as err:
        require_unchanged(before, Answer(AnswerStatus.TIMEOUT), aaaa, HOST)
    assert err.value.reason is AddressReason.ANSWER_INVALID


def test_policy_has_no_switch() -> None:
    """У16: ослабить политику нечем — ни параметром, ни переменной окружения."""
    assert list(inspect.signature(evaluate).parameters) == ["a", "aaaa", "host_addresses"]
    source = inspect.getsource(inspect.getmodule(evaluate) or evaluate)
    assert "environ" not in source and "socket" not in source

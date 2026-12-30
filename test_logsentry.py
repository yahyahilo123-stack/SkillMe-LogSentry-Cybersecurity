from logsentry import detect_brute_force, detect_spraying, parse_line


def make(minute, second=0, user="alice", ip="192.168.1.5", status="FAILED"):
    return parse_line(f"2026-12-26 10:{minute:02d}:{second:02d} "
                      f"username={user} ip={ip} status={status}")


def test_burst_is_flagged():
    entries = [make(0, s) for s in (0, 10, 20, 30, 40)]
    assert detect_brute_force(entries) == {"192.168.1.5": 5}


def test_spread_over_an_hour_is_not_flagged():
    entries = [make(m) for m in (0, 15, 30, 45, 59)]
    assert detect_brute_force(entries) == {}


def test_below_threshold_is_not_flagged():
    assert detect_brute_force([make(0, s) for s in range(4)]) == {}


def test_successes_are_ignored():
    entries = [make(0, s, status="SUCCESS") for s in range(10)]
    assert detect_brute_force(entries) == {}


def test_unsorted_events_are_flagged():
    entries = [make(0, s) for s in (40, 0, 30, 10, 20)]
    assert "192.168.1.5" in detect_brute_force(entries)


def test_window_edge_is_included():
    entries = [make(0), make(0, 30), make(1), make(1, 30), make(2)]
    assert "192.168.1.5" in detect_brute_force(entries)


def test_user_attacked_from_many_ips():
    entries = [make(0, s, ip=f"192.168.1.{s + 1}") for s in range(5)]
    assert detect_brute_force(entries, "username") == {"alice": 5}


def test_password_spraying():
    entries = [make(0, i, user=u) for i, u in enumerate("abcd")]
    assert detect_spraying(entries) == {"192.168.1.5": 4}


def test_malformed_line():
    assert parse_line("INVALID LOG ENTRY") is None
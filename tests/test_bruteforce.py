def detect_brute_force(failed_attempts, threshold=5):
    """
    Returns True when failed login attempts exceed the threshold.
    """
    return failed_attempts > threshold


def test_brute_force_detected():
    assert detect_brute_force(6) is True


def test_normal_failed_logins():
    assert detect_brute_force(3) is False


def test_exact_threshold():
    assert detect_brute_force(5) is False
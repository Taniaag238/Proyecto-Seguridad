from src.utils.config import DEFAULT_PORT, DEFAULT_SYMMETRIC, DEFAULT_ASYMMETRIC


def test_default_config():
    assert 1 <= DEFAULT_PORT <= 65535
    assert DEFAULT_SYMMETRIC == "Camellia"
    assert DEFAULT_ASYMMETRIC == "RSA"

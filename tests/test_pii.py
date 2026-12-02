import pytest

from app.detectors.pii import PIIDetector, luhn_valid

det = PIIDetector()


def entities(text):
    return [f.entity for f in det.detect(text)]


@pytest.mark.parametrize("text,entity", [
    ("contact jane.doe@bsu.edu", "EMAIL"),
    ("call (765) 555-0134", "PHONE"),
    ("call 765-555-0134", "PHONE"),
    ("ssn 123-45-6789", "SSN"),
    ("card 4111 1111 1111 1111", "CREDIT_CARD"),
    ("card 5500-0000-0000-0004", "CREDIT_CARD"),
    ("server 192.168.10.24", "IP_ADDRESS"),
    ("key sk-proj-abcdefghijklmnopqrstuv1234", "API_KEY"),
    ("token ghp_" + "a" * 36, "API_KEY"),
    ("aws AKIAIOSFODNN7EXAMPLE", "AWS_ACCESS_KEY"),
    ("jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U", "JWT"),
    ("password: hunter2!!", "PASSWORD"),
    ("-----BEGIN RSA PRIVATE KEY-----\nMIIEow\n-----END RSA PRIVATE KEY-----", "PRIVATE_KEY"),
])
def test_detects_entities(text, entity):
    assert entity in entities(text)


@pytest.mark.parametrize("text", [
    "card 4111 1111 1111 1112",   # fails Luhn
    "ssn 000-12-3456",            # invalid area
    "ssn 666-12-3456",
    "version 1.2.3",
    "We had 1234567 visitors",
    "Room 101, building 3",
])
def test_no_false_entities(text):
    assert entities(text) == []


def test_luhn():
    assert luhn_valid("4111111111111111")
    assert not luhn_valid("4111111111111112")


def test_mask_replaces_values():
    text = "Email jane@bsu.edu or call 765-555-0134."
    masked = PIIDetector.mask(text, det.detect(text))
    assert masked == "Email [EMAIL] or call [PHONE]."


def test_password_masks_only_value():
    text = "password: hunter2!!"
    assert PIIDetector.mask(text, det.detect(text)) == "password: [PASSWORD]"


def test_mask_subset_of_entities():
    text = "jane@bsu.edu 765-555-0134"
    assert PIIDetector.mask(text, det.detect(text), {"EMAIL"}) == "[EMAIL] 765-555-0134"


def test_preview_does_not_leak_full_value():
    f = det.detect("ssn 123-45-6789")[0]
    assert "123-45-6789" not in f.preview

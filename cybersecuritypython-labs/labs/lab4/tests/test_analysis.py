
import copy
import pytest

from labs.lab4.analysis import extract_record, build_report


CVE_ID = "CVE-2024-12345"


@pytest.fixture
def payload():
    """Створює нову синтетичну відповідь NVD для кожного тесту."""

    return {
        "vulnerabilities": [
            {
                "cve": {
                    "id": CVE_ID,
                    "vulnStatus": "Analyzed",
                    "descriptions": [
                        {
                            "lang": "en",
                            "value": "Sample vulnerability."
                        }
                    ],
                    "metrics": {
                        "cvssMetricV31": [
                            {
                                "source": "nvd@nist.gov",
                                "type": "Primary",
                                "cvssData": {
                                    "version": "3.1",
                                    "vectorString": "CVSS:3.1/AV:N",
                                    "baseScore": 9.8,
                                    "availabilityImpact": "HIGH"
                                }
                            }
                        ]
                    }
                }
            }
        ]
    }


def get_report(payload):
    record = extract_record(payload, CVE_ID)
    return build_report(record, CVE_ID, 7)


# 1. Перевірка порога

@pytest.mark.parametrize(
    "score, expected",
    [
        (6.9, "other"),
        (7.0, "review"),
        (8.5, "review"),
        (10.0, "review")
    ]
)
def test_score_threshold(payload, score, expected):
    payload["vulnerabilities"][0]["cve"]["metrics"][
        "cvssMetricV31"
    ][0]["cvssData"]["baseScore"] = score

    assert get_report(payload)["decision"] == expected


def test_wrong_availability_impact(payload):
    """Висока оцінка, але ознака не відповідає правилу."""

    cvss = payload["vulnerabilities"][0]["cve"]["metrics"][
        "cvssMetricV31"
    ][0]["cvssData"]

    cvss["baseScore"] = 9.8
    cvss["availabilityImpact"] = "LOW"

    assert get_report(payload)["decision"] == "other"


# 2. Перевірка відсутніх записів і даних

def test_record_not_found():
    payload = {"vulnerabilities": []}

    record = extract_record(payload, CVE_ID)
    report = build_report(record, CVE_ID, 7)

    assert report["decision"] == "not_found"
    assert report["score"] is None
    assert report["description"] is None
    assert report["observed"] is None


def test_rejected_record(payload):
    payload["vulnerabilities"][0]["cve"]["vulnStatus"] = "Rejected"

    assert get_report(payload)["decision"] == "rejected"


def test_missing_status(payload):
    del payload["vulnerabilities"][0]["cve"]["vulnStatus"]

    assert get_report(payload)["decision"] == "insufficient_data"


def test_missing_metrics(payload):
    del payload["vulnerabilities"][0]["cve"]["metrics"]

    assert get_report(payload)["decision"] == "insufficient_data"


def test_missing_cvss_metric(payload):
    payload["vulnerabilities"][0]["cve"]["metrics"] = {}

    assert get_report(payload)["decision"] == "insufficient_data"


def test_missing_variant_field(payload):
    cvss = payload["vulnerabilities"][0]["cve"]["metrics"][
        "cvssMetricV31"
    ][0]["cvssData"]

    del cvss["availabilityImpact"]

    report = get_report(payload)

    assert report["decision"] == "insufficient_data"
    assert report["score"] == 9.8
    assert report["observed"] is None


# 3. Перевірка неправильних типів і значень

@pytest.mark.parametrize(
    "value",
    [None, "", "INVALID", 123, True]
)
def test_invalid_availability_impact(payload, value):
    cvss = payload["vulnerabilities"][0]["cve"]["metrics"][
        "cvssMetricV31"
    ][0]["cvssData"]

    cvss["availabilityImpact"] = value

    with pytest.raises(ValueError):
        get_report(payload)


@pytest.mark.parametrize(
    "score",
    [None, True, -1, 11, float("nan"), float("inf"), "9.8"]
)
def test_invalid_base_score(payload, score):
    cvss = payload["vulnerabilities"][0]["cve"]["metrics"][
        "cvssMetricV31"
    ][0]["cvssData"]

    cvss["baseScore"] = score

    with pytest.raises(ValueError):
        extract_record(payload, CVE_ID)


# 4. Перевірка вибору Primary

def test_primary_has_priority_over_secondary(payload):
    metrics = payload["vulnerabilities"][0]["cve"]["metrics"]

    secondary = {
        "source": "secondary@example.com",
        "type": "Secondary",
        "cvssData": {
            "version": "3.1",
            "baseScore": 9.8,
            "availabilityImpact": "LOW"
        }
    }

    primary = {
        "source": "primary@example.com",
        "type": "Primary",
        "cvssData": {
            "version": "3.1",
            "baseScore": 8.0,
            "availabilityImpact": "HIGH"
        }
    }

    metrics["cvssMetricV31"] = [secondary, primary]

    report = get_report(payload)

    assert report["score"] == 8.0
    assert report["score_source"] == "primary@example.com"
    assert report["observed"] == "HIGH"
    assert report["decision"] == "review"


def test_first_metric_selected_without_primary(payload):
    metrics = payload["vulnerabilities"][0]["cve"]["metrics"]

    first = {
        "source": "first@example.com",
        "type": "Secondary",
        "cvssData": {
            "version": "3.1",
            "baseScore": 8.0,
            "availabilityImpact": "HIGH"
        }
    }

    second = {
        "source": "second@example.com",
        "type": "Secondary",
        "cvssData": {
            "version": "3.1",
            "baseScore": 9.8,
            "availabilityImpact": "LOW"
        }
    }

    metrics["cvssMetricV31"] = [first, second]

    report = get_report(payload)

    assert report["score"] == 8.0
    assert report["score_source"] == "first@example.com"
    assert report["decision"] == "review"


# 5. Перевірка незмінності payload

def test_payload_is_not_modified(payload):
    original = copy.deepcopy(payload)

    extract_record(payload, CVE_ID)

    assert payload == original


# 6. Перевірка структури відповіді

@pytest.mark.parametrize(
    "bad_payload",
    [
        None,
        [],
        {},
        {"vulnerabilities": None},
        {"vulnerabilities": {}},
        {"vulnerabilities": [None]},
        {"vulnerabilities": [{"cve": None}]},
        {"vulnerabilities": [{ "cve": {"id": "CVE-2024-99999"} }]}
    ]
)
def test_invalid_payload(bad_payload):
    with pytest.raises(ValueError):
        extract_record(bad_payload, CVE_ID)


def test_invalid_variant():
    with pytest.raises(ValueError):
        build_report(None, CVE_ID, 16)

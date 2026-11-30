
import json

import pytest

from labs.lab4 import main as main_module


CVE_ID = "CVE-2024-12345"


@pytest.fixture
def sample_payload():
    """Створює тестову відповідь NVD."""

    return {
        "vulnerabilities": [
            {
                "cve": {
                    "id": CVE_ID,
                    "vulnStatus": "Analyzed",
                    "descriptions": [
                        {
                            "lang": "en",
                            "value": "Test vulnerability."
                        }
                    ],
                    "metrics": {
                        "cvssMetricV31": [
                            {
                                "type": "Primary",
                                "source": "nvd@nist.gov",
                                "cvssData": {
                                    "version": "3.1",
                                    "baseScore": 9.8,
                                    "vectorString": "CVSS:3.1/AV:N",
                                    "availabilityImpact": "HIGH"
                                }
                            }
                        ]
                    }
                }
            }
        ]
    }


# 1. Успішний локальний запуск

def test_local_json_run(tmp_path, monkeypatch, capsys, sample_payload):
    json_file = tmp_path / "nvd_sample.json"

    json_file.write_text(
        json.dumps(sample_payload),
        encoding="utf-8"
    )

    def forbidden_network(*args, **kwargs):
        pytest.fail("Локальний режим не повинен виконувати HTTP-запити.")

    monkeypatch.setattr(
        main_module,
        "fetch_response",
        forbidden_network
    )

    exit_code = main_module.main([
        "--cve", CVE_ID,
        "--input", str(json_file)
    ])

    captured = capsys.readouterr()

    assert exit_code == 0
    assert captured.err == ""

    report = json.loads(captured.out)

    assert report["cve_id"] == CVE_ID
    assert report["variant"] == 7
    assert report["score"] == 9.8
    assert report["observed"] == "HIGH"
    assert report["decision"] == "review"


# 2. Некоректний JSON

def test_invalid_json_file(tmp_path, capsys):
    json_file = tmp_path / "invalid.json"
    json_file.write_text("{invalid json", encoding="utf-8")

    exit_code = main_module.main([
        "--cve", CVE_ID,
        "--input", str(json_file)
    ])

    captured = capsys.readouterr()

    assert exit_code == 1
    assert captured.out == ""
    assert "JSON" in captured.err


# 3. Відсутній файл

def test_missing_file(tmp_path, capsys):
    json_file = tmp_path / "missing.json"

    exit_code = main_module.main([
        "--cve", CVE_ID,
        "--input", str(json_file)
    ])

    captured = capsys.readouterr()

    assert exit_code == 1
    assert captured.out == ""
    assert "Файл" in captured.err


# 4. Неправильний формат CVE

def test_invalid_cve(capsys):
    with pytest.raises(SystemExit) as error:
        main_module.main(["--cve", "cve-2024-12345"])

    assert error.value.code == 2


# 5. Відсутній обов'язковий аргумент

def test_missing_cve_argument():
    with pytest.raises(SystemExit) as error:
        main_module.main([])

    assert error.value.code == 2


# 6. Перевірка неправильного номера варіанта

@pytest.mark.parametrize(
    "variant",
    [0, 16, True, False, "7", 7.0]
)
def test_invalid_variant(monkeypatch, variant, capsys):
    monkeypatch.setattr(
        main_module,
        "VARIANT_NUMBER",
        variant
    )

    exit_code = main_module.main([
        "--cve", CVE_ID
    ])

    captured = capsys.readouterr()

    assert exit_code == 2
    assert captured.out == ""
    assert "варіанта" in captured.err


# 7. Перевірка успішного результату not_found

def test_not_found_exit_code_zero(tmp_path, capsys):
    json_file = tmp_path / "empty.json"

    json_file.write_text(
        json.dumps({"vulnerabilities": []}),
        encoding="utf-8"
    )

    exit_code = main_module.main([
        "--cve", CVE_ID,
        "--input", str(json_file)
    ])

    captured = capsys.readouterr()
    report = json.loads(captured.out)

    assert exit_code == 0
    assert report["decision"] == "not_found"

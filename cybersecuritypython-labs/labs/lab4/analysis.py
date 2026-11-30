import math

def extract_record(payload, cve_id):
    # Перевіряє відповідь NVD та витягує дані CVE. Повертає None, якщо запис не знайдено. Не змінює переданий payload.

    if not isinstance(payload, dict):
        raise ValueError("Відповідь NVD повинна бути словником.")

    if "vulnerabilities" not in payload:
        raise ValueError("Відсутнє поле vulnerabilities.")

    vulnerabilities = payload["vulnerabilities"]

    if not isinstance(vulnerabilities, list):
        raise ValueError("vulnerabilities повинно бути списком.")

    if len(vulnerabilities) > 1:
        raise ValueError("Відповідь містить більше одного запису.")

    if not vulnerabilities:
        return None

    item = vulnerabilities[0]

    if not isinstance(item, dict):
        raise ValueError("Елемент vulnerabilities повинен бути словником.")

    cve = item.get("cve")

    if not isinstance(cve, dict):
        raise ValueError("Поле cve повинно бути словником.")

    if cve.get("id") != cve_id:
        raise ValueError("Ідентифікатор CVE не збігається із запитаним.")

    # Статус CVE
    vuln_status = cve.get("vulnStatus")

    if "vulnStatus" in cve:
        if not isinstance(vuln_status, str) or not vuln_status.strip():
            raise ValueError("vulnStatus повинен бути непорожнім рядком.")

    # Англійський опис
    description = None

    if "descriptions" in cve:
        descriptions = cve["descriptions"]

        if not isinstance(descriptions, list):
            raise ValueError("descriptions повинно бути списком.")

        for entry in descriptions:
            if not isinstance(entry, dict):
                raise ValueError("Елемент descriptions повинен бути словником.")

            lang = entry.get("lang")
            value = entry.get("value")

            if not isinstance(lang, str):
                raise ValueError("lang повинен бути рядком.")

            if not isinstance(value, str):
                raise ValueError("value повинен бути рядком.")

            if description is None and lang == "en" and value.strip():
                description = value

    record = {
        "cve_id": cve_id,
        "description": description,
        "vuln_status": vuln_status,
        "score": None,
        "score_source": None,
        "version": None,
        "vector": None,
        "cvss_data": None
    }

    # Для Rejected та відсутнього статусу оцінки не аналізуємо.
    if vuln_status is None or vuln_status == "Rejected":
        return record

    # Перевірка metrics
    if "metrics" not in cve:
        return record

    metrics = cve["metrics"]

    if not isinstance(metrics, dict):
        raise ValueError("metrics повинно бути словником.")

    if "cvssMetricV31" not in metrics:
        return record

    metric_list = metrics["cvssMetricV31"]

    if not isinstance(metric_list, list):
        raise ValueError("cvssMetricV31 повинно бути списком.")

    if not metric_list:
        return record

    for metric in metric_list:
        if not isinstance(metric, dict):
            raise ValueError("Елемент cvssMetricV31 повинен бути словником.")

    # Вибираємо Primary або перший елемент.
    selected = next(
        (metric for metric in metric_list
         if metric.get("type") == "Primary"),
        metric_list[0]
    )

    if "cvssData" not in selected:
        raise ValueError("Відсутнє поле cvssData.")

    cvss_data = selected["cvssData"]

    if not isinstance(cvss_data, dict):
        raise ValueError("cvssData повинно бути словником.")

    # Перевірка базової оцінки
    if "baseScore" not in cvss_data:
        raise ValueError("Відсутнє поле baseScore.")

    score = cvss_data["baseScore"]

    if (
        isinstance(score, bool)
        or not isinstance(score, (int, float))
        or not math.isfinite(score)
        or not 0 <= score <= 10
    ):
        raise ValueError("baseScore повинен бути числом від 0 до 10.")

    # Допоміжна перевірка необов'язкових рядків
    def optional_string(data, key):
        if key not in data:
            return None

        value = data[key]

        if not isinstance(value, str) or not value.strip():
            raise ValueError(f"{key} повинен бути непорожнім рядком.")

        return value

    version = optional_string(cvss_data, "version")

    if version is not None and version != "3.1":
        raise ValueError("Підтримується лише CVSS 3.1.")

    vector = optional_string(cvss_data, "vectorString")
    source = optional_string(selected, "source")

    record.update({
        "score": score,
        "score_source": source,
        "version": version,
        "vector": vector,
        "cvss_data": cvss_data
    })

    return record


def build_report(record, cve_id, variant):
    """
    Формує JSON-звіт за правилом відповідного варіанта.

    record — результат extract_record() або None.
    Для варіанта 7 перевіряється високий вплив на доступність:
    baseScore >= 7.0 та availabilityImpact == HIGH.
    """

    if (
        isinstance(variant, bool)
        or not isinstance(variant, int)
        or not 1 <= variant <= 15
    ):
        raise ValueError("Номер варіанта повинен бути цілим числом від 1 до 15.")

    # Правило варіанта 7
    rules = {
        7: {
            "threshold": 7.0,
            "field": "availabilityImpact",
            "expected": "HIGH"
        }
    }

    if variant not in rules:
        raise ValueError("Правило для цього варіанта не визначено.")

    rule = rules[variant]

    # CVE не знайдено
    if record is None:
        return {
            "cve_id": cve_id,
            "variant": variant,
            "description": None,
            "vuln_status": None,
            "cvss_version": None,
            "score": None,
            "score_source": None,
            "vector": None,
            "rule": rule.copy(),
            "observed": None,
            "decision": "not_found"
        }

    if not isinstance(record, dict):
        raise ValueError("Внутрішній запис повинен бути словником.")

    if record.get("cve_id") != cve_id:
        raise ValueError("Ідентифікатор внутрішнього запису не збігається.")

    description = record["description"]
    vuln_status = record["vuln_status"]

    report = {
        "cve_id": cve_id,
        "variant": variant,
        "description": description,
        "vuln_status": vuln_status,
        "cvss_version": None,
        "score": None,
        "score_source": None,
        "vector": None,
        "rule": rule.copy(),
        "observed": None,
        "decision": None
    }

    # Відхилена вразливість
    if vuln_status == "Rejected":
        report["decision"] = "rejected"
        return report

    # Відсутній статус
    if vuln_status is None:
        report["decision"] = "insufficient_data"
        return report

    score = record["score"]
    cvss_data = record["cvss_data"]

    # Оцінка відсутня
    if score is None or cvss_data is None:
        report["decision"] = "insufficient_data"
        return report

    # Переносимо доступні дані оцінки у звіт
    report.update({
        "cvss_version": record["version"],
        "score": score,
        "score_source": record["score_source"],
        "vector": record["vector"]
    })

    if not isinstance(cvss_data, dict):
        raise ValueError("cvss_data повинно бути словником.")

    field = rule["field"]

    # Поле варіанта відсутнє
    if field not in cvss_data:
        report["decision"] = "insufficient_data"
        return report

    observed = cvss_data[field]

    # Допустимі значення availabilityImpact
    allowed_values = {"NONE", "LOW", "HIGH"}

    if not isinstance(observed, str) or observed not in allowed_values:
        raise ValueError(
            f"Некоректне значення {field}: очікується NONE, LOW або HIGH."
        )

    report["observed"] = observed

    # Перевірка правила варіанта
    if score >= rule["threshold"] and observed == rule["expected"]:
        report["decision"] = "review"
    else:
        report["decision"] = "other"

    return report

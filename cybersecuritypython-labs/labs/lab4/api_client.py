import os
import requests


NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
REQUEST_TIMEOUT = (3.05, 10)


class UnexpectedStatusError(Exception):
    """Помилка неочікуваного HTTP-статусу."""


def build_headers():
    """Формує HTTP-заголовки для запиту NVD API."""

    headers = {
        "Accept": "application/json"
    }

    api_key = os.getenv("NVD_API_KEY")

    if api_key and api_key.strip():
        headers["apiKey"] = api_key.strip()

    return headers


def fetch_response(cve_id):
    """Виконує один GET-запит до NVD API."""

    response = requests.get(
        NVD_API_URL,
        params={"cveId": cve_id},
        headers=build_headers(),
        timeout=REQUEST_TIMEOUT,
        allow_redirects=False
    )

    response.raise_for_status()

    if response.status_code != 200:
        raise UnexpectedStatusError(
            f"Неочікуваний HTTP-статус: {response.status_code}"
        )

    return response.json()

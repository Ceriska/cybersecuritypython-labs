
from unittest.mock import Mock

import pytest
import requests

from labs.lab4 import api_client


CVE_ID = "CVE-2099-10001"

PAYLOAD = {
    "startIndex": 0,
    "totalResults": 0,
    "vulnerabilities": []
}


@pytest.fixture
def response():
    mock = Mock(spec=requests.Response)
    mock.status_code = 200
    mock.headers = {
        "Content-Type": "application/json; charset=utf-8"
    }
    mock.json.return_value = PAYLOAD
    return mock


# 1. Перевірка заголовків

def test_headers_without_api_key(monkeypatch):
    monkeypatch.delenv("NVD_API_KEY", raising=False)

    assert api_client.build_headers() == {
        "Accept": "application/json"
    }


def test_headers_with_api_key(monkeypatch):
    monkeypatch.setenv("NVD_API_KEY", "  fake-test-key  ")

    assert api_client.build_headers() == {
        "Accept": "application/json",
        "apiKey": "fake-test-key"
    }


def test_headers_with_empty_key(monkeypatch):
    monkeypatch.setenv("NVD_API_KEY", "   ")

    assert api_client.build_headers() == {
        "Accept": "application/json"
    }


# 2. Успішний запит

def test_fetch_uses_expected_request(monkeypatch, response):
    fake_get = Mock(return_value=response)

    monkeypatch.setattr(
        api_client.requests,
        "get",
        fake_get
    )

    result = api_client.fetch_response(CVE_ID)

    assert result == PAYLOAD

    fake_get.assert_called_once_with(
        "https://services.nvd.nist.gov/rest/json/cves/2.0",
        params={"cveId": CVE_ID},
        headers={"Accept": "application/json"},
        timeout=(3.05, 10),
        allow_redirects=False
    )

    response.raise_for_status.assert_called_once_with()
    response.json.assert_called_once_with()


# 3. Помилка з'єднання

def test_connection_error(monkeypatch):
    fake_get = Mock(
        side_effect=requests.exceptions.ConnectionError()
    )

    monkeypatch.setattr(
        api_client.requests,
        "get",
        fake_get
    )

    with pytest.raises(requests.exceptions.ConnectionError):
        api_client.fetch_response(CVE_ID)


# 4. Помилка таймауту

def test_timeout_error(monkeypatch):
    fake_get = Mock(
        side_effect=requests.exceptions.Timeout()
    )

    monkeypatch.setattr(
        api_client.requests,
        "get",
        fake_get
    )

    with pytest.raises(requests.exceptions.Timeout):
        api_client.fetch_response(CVE_ID)


# 5. HTTP-помилка

def test_http_error(monkeypatch, response):
    response.status_code = 500

    error_response = Mock(spec=requests.Response)
    error_response.status_code = 500

    response.raise_for_status.side_effect = requests.exceptions.HTTPError(
        response=error_response
    )

    monkeypatch.setattr(
        api_client.requests,
        "get",
        Mock(return_value=response)
    )

    with pytest.raises(requests.exceptions.HTTPError):
        api_client.fetch_response(CVE_ID)


# 6. Неочікуваний статус

def test_unexpected_status(monkeypatch, response):
    response.status_code = 302

    monkeypatch.setattr(
        api_client.requests,
        "get",
        Mock(return_value=response)
    )

    with pytest.raises(api_client.UnexpectedStatusError):
        api_client.fetch_response(CVE_ID)


# 7. Некоректний JSON

def test_invalid_json(monkeypatch, response):
    response.json.side_effect = requests.exceptions.JSONDecodeError(
        "Invalid JSON", "{", 1
    )

    monkeypatch.setattr(
        api_client.requests,
        "get",
        Mock(return_value=response)
    )

    with pytest.raises(requests.exceptions.JSONDecodeError):
        api_client.fetch_response(CVE_ID)

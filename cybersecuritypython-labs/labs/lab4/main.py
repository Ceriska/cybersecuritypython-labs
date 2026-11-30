import argparse
import json
import re
import sys
import requests
from shared.student import VARIANT_NUMBER
from .api_client import (
    fetch_response,
    UnexpectedStatusError
)
from .analysis import extract_record, build_report


CVE_PATTERN = r"CVE-[0-9]{4}-[0-9]{4,}"


def load_response(path):
    """Зчитує локальну відповідь NVD із JSON-файла."""

    try:
        with open(path, "r", encoding="utf-8") as file:
            return json.load(file)

    except FileNotFoundError:
        raise ValueError("Файл із відповіддю NVD не знайдено.")

    except PermissionError:
        raise ValueError("Немає дозволу на читання файла.")

    except UnicodeDecodeError:
        raise ValueError("Файл не має коректного UTF-8 кодування.")

    except json.JSONDecodeError:
        raise ValueError("Файл містить некоректний JSON.")

    except OSError:
        raise ValueError("Помилка читання локального файла.")


def main(argv=None):
    """Основна функція програми. Повертає код завершення."""

    # Перевірка номера варіанта
    if (
        isinstance(VARIANT_NUMBER, bool)
        or not isinstance(VARIANT_NUMBER, int)
        or not 1 <= VARIANT_NUMBER <= 15
    ):
        print(
            "Помилка: номер варіанта повинен бути цілим числом від 1 до 15.",
            file=sys.stderr
        )
        return 2

    # Аргументи командного рядка
    parser = argparse.ArgumentParser(
        description="Отримання та аналіз даних CVE з NVD."
    )

    parser.add_argument(
        "--cve",
        required=True,
        help="Ідентифікатор CVE."
    )

    parser.add_argument(
        "--input",
        help="Шлях до локального JSON-файла з відповіддю NVD."
    )

    args = parser.parse_args(argv)

    # Перевірка ідентифікатора CVE
    if not re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,}", args.cve):
        parser.error(
            "неправильний формат CVE. Очікується CVE-YYYY-NNNN."
        )

    # Отримання даних
    try:
        if args.input:
            response_data = load_response(args.input)
        else:
            response_data = fetch_response(args.cve)

    except FileNotFoundError as error:
        print(f"Помилка файла: {error}", file=sys.stderr)
        return 1

    except requests.exceptions.JSONDecodeError:
        print("Помилка: сервер повернув некоректний JSON.", file=sys.stderr)
        return 1

    except ValueError as error:
        print(f"Помилка даних: {error}", file=sys.stderr)
        return 1

    except requests.exceptions.Timeout:
        print("Помилка: перевищено час очікування відповіді NVD.", file=sys.stderr)
        return 1

    except requests.exceptions.ConnectionError:
        print("Помилка: не вдалося встановити з'єднання з NVD.", file=sys.stderr)
        return 1

    except requests.exceptions.HTTPError as error:
        status = error.response.status_code if error.response is not None else "невідомий"
        print(f"Помилка HTTP-запиту. Статус: {status}.", file=sys.stderr)
        return 1

    except UnexpectedStatusError as error:
        print(f"Помилка запиту: {error}", file=sys.stderr)
        return 1

    except requests.exceptions.RequestException:
        print("Помилка виконання HTTP-запиту.", file=sys.stderr)
        return 1

    # Аналіз отриманих даних
    try:
        record = extract_record(response_data, args.cve)

        report = build_report(
            record,
            args.cve,
            VARIANT_NUMBER
        )

    except ValueError as error:
        print(f"Помилка структури даних: {error}", file=sys.stderr)
        return 1

    print(json.dumps(report, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

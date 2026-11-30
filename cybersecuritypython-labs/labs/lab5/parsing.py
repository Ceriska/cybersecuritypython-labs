from bs4 import BeautifulSoup


def parse_page(html, source_file):
    soup = BeautifulSoup(html, "html.parser")

    container = soup.select_one("main#measurements")

    if container is None:
        raise ValueError(
            f"У файлі {source_file} не знайдено main#measurements"
        )

    cards = container.select("article.measurement")

    if not cards:
        raise ValueError(
            f"У файлі {source_file} не знайдено карток article.measurement"
        )

    records = []

    for index, card in enumerate(cards, start=1):
        record_id = card.get("data-id", "").strip()

        time_element = card.select_one("time")
        observed_at = (
            time_element.get("datetime", "").strip()
            if time_element else ""
        )

        group_element = card.select_one(".group")
        group = group_element.get_text(strip=True) if group_element else ""

        x_element = card.select_one(".x")
        x = x_element.get_text(strip=True) if x_element else ""

        y_element = card.select_one(".y")
        y = y_element.get_text(strip=True) if y_element else ""

        records.append({
            "source_file": source_file,
            "card_index": index,
            "record_id": record_id,
            "observed_at": observed_at,
            "group": group,
            "x": x,
            "y": y
        })

    return records

import argparse
import json
import sys
from pathlib import Path
import pandas as pd
from config import VARIANT_NUMBER, THRESHOLD
from parsing import parse_page
from analysis import (
    clean_data,
    create_group_summary,
    calculate_numpy_stats,
    calculate_correlation
)

def parse_arguments():
    base_dir = Path(__file__).resolve().parent

    parser = argparse.ArgumentParser(
        description="Очищення та аналіз HTML-даних"
    )

    parser.add_argument(
        "--input-dir",
        type=Path,
        default=base_dir / "data" / "lab5_data" / f"variant_{VARIANT_NUMBER:02d}",
        help="Папка з HTML-файлами"
    )

    parser.add_argument(
        "--output-dir",
        type=Path,
        default=base_dir / "results",
        help="Папка для результатів"
    )

    return parser.parse_args()

def load_input_data(input_dir):
    records = []

    for filename in ["page_1.html", "page_2.html"]:
        file_path = input_dir / filename

        if not file_path.is_file():
            raise FileNotFoundError(
                f"Не знайдено файл: {file_path}"
            )

        try:
            with open(file_path, "r", encoding="utf-8") as file:
                html = file.read()
        except UnicodeDecodeError:
            raise ValueError(
                f"Файл має неправильне кодування UTF-8: {file_path}"
            )

        page_records = parse_page(html, filename)
        records.extend(page_records)

    return pd.DataFrame(records)

def create_conclusion(group_summary, correlation):
    if group_summary.empty:
        max_groups = []
    else:
        max_count = group_summary["above_count"].max()
        max_groups = group_summary.loc[
            group_summary["above_count"] == max_count,
            "group"
        ].tolist()

    if max_groups:
        groups_text = ", ".join(max_groups)
        max_text = (
            f"Найбільшу кількість доставок із тривалістю "
            f"не менше {THRESHOLD} годин мають групи: "
            f"{groups_text} ({max_count})."
        )
    else:
        max_text = "Дані для визначення групи відсутні."

    overall_r = correlation["overall"]["r"]

    if overall_r is None:
        correlation_text = (
            "Загальну кореляцію Пірсона визначити неможливо "
            "через недостатню кількість пар або сталі значення."
        )
    else:
        correlation_text = (
            f"Загальний коефіцієнт кореляції Пірсона становить "
            f"{overall_r:.4f}. Він характеризує силу та напрям "
            f"лінійного зв'язку між відстанню і тривалістю доставки."
        )

    return max_text + "\n" + correlation_text

def save_results(
    output_dir,
    clean_df,
    rejected_df,
    group_summary,
    mean_y,
    std_y,
    correlation,
    quality
):
    if output_dir.exists() and any(output_dir.iterdir()):
        raise FileExistsError(
            f"Папка для результатів не порожня: {output_dir}. "
            "Вибери іншу папку або звільни цю."
        )

    output_dir.mkdir(parents=True, exist_ok=True)

    summary = {
        "variant": VARIANT_NUMBER,
        "threshold": THRESHOLD,
        "quality": quality,
        "numpy_summary": {
            "mean_y": mean_y,
            "std_y": std_y
        },
        "correlation": correlation
    }

    try:
        clean_df.to_csv(
            output_dir / "clean.csv",
            index=False,
            encoding="utf-8-sig",
            date_format="%Y-%m-%d",
            na_rep=""
        )

        rejected_df.to_csv(
            output_dir / "rejected.csv",
            index=False,
            encoding="utf-8-sig"
        )

        group_summary.to_csv(
            output_dir / "group_summary.csv",
            index=False,
            encoding="utf-8-sig",
            na_rep=""
        )

        with open(
            output_dir / "summary.json",
            "w",
            encoding="utf-8"
        ) as file:
            json.dump(
                summary,
                file,
                ensure_ascii=False,
                indent=4,
                allow_nan=False
            )

    except (OSError, ValueError, TypeError) as error:
        raise RuntimeError(
            f"Не вдалося повністю зберегти результати. "
            f"Перевір папку {output_dir}. Причина: {error}"
        ) from error

    print(f"\nРезультати успішно збережено в: {output_dir}")

def main():
    args = parse_arguments()

    try:
        # 1. Завантаження даних
        df = load_input_data(args.input_dir)

        # 2. Очищення даних
        clean_df, rejected_df = clean_data(df)

        if clean_df.empty:
            raise ValueError(
                "Після очищення не залишилося жодного коректного запису."
            )

        # 3. Підрахунок показників якості
        raw_count = len(df)
        rejected_count = len(rejected_df)
        clean_count = len(clean_df)
        duplicate_count = raw_count - rejected_count - clean_count
        missing_y_count = int(clean_df["y"].isna().sum())

        assert raw_count == (
            rejected_count + duplicate_count + clean_count
        )

        quality = {
            "raw_count": int(raw_count),
            "rejected_count": int(rejected_count),
            "duplicate_count": int(duplicate_count),
            "clean_count": int(clean_count),
            "missing_y_count": int(missing_y_count)
        }

        # 4. Статистичний аналіз
        group_summary = create_group_summary(clean_df, THRESHOLD)
        mean_y, std_y = calculate_numpy_stats(clean_df)

        # 5. Обчислення кореляції
        correlation = calculate_correlation(clean_df)

        # 6. Збереження результатів
        save_results(
            args.output_dir,
            clean_df,
            rejected_df,
            group_summary,
            mean_y,
            std_y,
            correlation,
            quality
        )

        # 7. Виведення результатів
        print("\nПОКАЗНИКИ ЯКОСТІ ДАНИХ")
        for name, value in quality.items():
            print(f"{name}: {value}")

        print("\nСТАТИСТИКА ЗА ГРУПАМИ")
        print(group_summary.to_string(index=False))

        print("\nСТАТИСТИКА NUMPY")
        print(f"Середнє значення y: {mean_y}")
        print(f"Стандартне відхилення y: {std_y}")

        print("\nКОРЕЛЯЦІЯ ПІРСОНА")
        print(json.dumps(
            correlation,
            ensure_ascii=False,
            indent=4
        ))

        print("\nКОРОТКИЙ ВИСНОВОК")
        print(create_conclusion(group_summary, correlation))

        return 0

    except (FileNotFoundError, FileExistsError, ValueError,
            RuntimeError, OSError) as error:
        print(f"\nПОМИЛКА: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())


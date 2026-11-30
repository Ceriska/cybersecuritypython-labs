import math
import re
from datetime import datetime
import numpy as np
import pandas as pd
from scipy.stats import pearsonr


def clean_data(df):
    valid_records = []
    rejected_records = []

    for _, row in df.iterrows():
        original = row.to_dict()
        record = original.copy()
        reason = ""

        # Перевірка record_id
        record["record_id"] = str(record["record_id"]).strip()

        if not record["record_id"]:
            reason = "Відсутній record_id"

        # Перевірка дати
        if not reason:
            date_value = str(record["observed_at"]).strip()

            try:
                if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", date_value):
                    raise ValueError

                datetime.strptime(date_value, "%Y-%m-%d")
                record["observed_at"] = date_value

            except (ValueError, TypeError):
                reason = "Некоректна дата"

        # Перевірка групи
        if not reason:
            record["group"] = str(record["group"]).strip()

            if record["group"] not in [
                "group-1", "group-2", "group-3", "group-4"
            ]:
                reason = "Некоректна група"

        # Перетворення числових значень
        def convert_number(value):
            value = str(value).strip().replace(",", ".")
            number = float(value)

            if not math.isfinite(number) or number < 0:
                raise ValueError

            return number

        # Перевірка x
        if not reason:
            try:
                record["x"] = convert_number(record["x"])
            except (ValueError, TypeError):
                reason = "Некоректне значення x"

        # Перевірка y
        if not reason:
            y_value = str(record["y"]).strip()

            if y_value in ["", "—"]:
                record["y"] = np.nan
            else:
                try:
                    record["y"] = convert_number(y_value)
                except (ValueError, TypeError):
                    reason = "Некоректне значення y"

        # Розподіл записів
        if reason:
            rejected_record = original.copy()
            rejected_record["reason"] = reason
            rejected_records.append(rejected_record)
        else:
            valid_records.append(record)

    valid_df = pd.DataFrame(valid_records)

    rejected_df = pd.DataFrame(
        rejected_records,
        columns=list(df.columns) + ["reason"]
    )

    # Усунення дублікатів за record_id
    valid_df = valid_df.drop_duplicates(
        subset=["record_id"],
        keep="first"
    ).copy()

    # Перетворення дат
    valid_df["observed_at"] = pd.to_datetime(
        valid_df["observed_at"],
        format="%Y-%m-%d"
    )

    return valid_df, rejected_df


def create_group_summary(clean_df, threshold):
    summary_records = []

    for group_name, group_data in clean_df.groupby("group"):
        known_y = group_data["y"].dropna()

        summary_records.append({
            "group": group_name,
            "rows": len(group_data),
            "known_y": len(known_y),
            "missing_y": group_data["y"].isna().sum(),
            "mean_y": known_y.mean() if len(known_y) > 0 else np.nan,
            "median_y": known_y.median() if len(known_y) > 0 else np.nan,
            "above_count": int((known_y >= threshold).sum())
        })

    summary_df = pd.DataFrame(summary_records)

    return summary_df.sort_values(
        by="group"
    ).reset_index(drop=True)


def calculate_numpy_stats(clean_df):
    y_values = clean_df["y"].dropna().to_numpy(dtype=float)

    if len(y_values) == 0:
        return None, None

    mean_y = float(np.mean(y_values))
    std_y = float(np.std(y_values, ddof=0))

    if not np.isfinite(mean_y) or not np.isfinite(std_y):
        raise ValueError(
            "Помилка обчислення: середнє або стандартне "
            "відхилення не є скінченним числом."
        )

    return mean_y, std_y

def calculate_correlation(data):
    def get_correlation(group_data):
        pairs = group_data[["x", "y"]].dropna()
        pair_count = len(pairs)

        if pair_count < 3:
            return {
                "pairs": int(pair_count),
                "r": None,
                "status": "insufficient_data"
            }

        if pairs["x"].nunique() < 2 or pairs["y"].nunique() < 2:
            return {
                "pairs": int(pair_count),
                "r": None,
                "status": "constant_input"
            }

        result = pearsonr(pairs["x"], pairs["y"])
        correlation = float(result.statistic)

        if not math.isfinite(correlation):
            raise ValueError("Некоректне значення кореляції Пірсона.")

        return {
            "pairs": int(pair_count),
            "r": correlation,
            "status": "ok"
        }

    overall = get_correlation(data)

    by_group = {}
    for group_name, group_data in data.groupby("group"):
        by_group[group_name] = get_correlation(group_data)

    return {
        "overall": overall,
        "by_group": by_group
    }
import unittest
from pathlib import Path
import pandas as pd
from labs.lab5.parsing import parse_page
from labs.lab5.analysis import (
    clean_data,
    create_group_summary,
    calculate_numpy_stats,
    calculate_correlation
)


class TestPipeline(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        base_dir = Path(__file__).resolve().parents[1]
        data_dir = base_dir / "data" / "lab5_data" / "variant_07"

        with open(data_dir / "page_1.html", encoding="utf-8") as file:
            html_1 = file.read()

        with open(data_dir / "page_2.html", encoding="utf-8") as file:
            html_2 = file.read()

        records = (
            parse_page(html_1, "page_1.html")
            + parse_page(html_2, "page_2.html")
        )

        cls.raw_df = pd.DataFrame(records)
        cls.clean_df, cls.rejected_df = clean_data(cls.raw_df)

    def test_raw_count(self):
        self.assertEqual(len(self.raw_df), 40)

    def test_clean_count(self):
        self.assertEqual(len(self.clean_df), 34)

    def test_rejected_count(self):
        self.assertEqual(len(self.rejected_df), 4)

    def test_duplicate_count(self):
        duplicates = (
            len(self.raw_df)
            - len(self.rejected_df)
            - len(self.clean_df)
        )
        self.assertEqual(duplicates, 2)

    def test_missing_y_count(self):
        self.assertEqual(self.clean_df["y"].isna().sum(), 2)

    def test_unique_record_ids(self):
        self.assertTrue(self.clean_df["record_id"].is_unique)

    def test_group_summary(self):
        summary = create_group_summary(self.clean_df, 24)

        self.assertEqual(len(summary), 4)
        self.assertEqual(
            list(summary["group"]),
            ["group-1", "group-2", "group-3", "group-4"]
        )

    def test_numpy_statistics(self):
        mean_y, std_y = calculate_numpy_stats(self.clean_df)

        self.assertTrue(pd.notna(mean_y))
        self.assertTrue(pd.notna(std_y))

    def test_quality_equation(self):
        raw_count = len(self.raw_df)
        rejected_count = len(self.rejected_df)
        clean_count = len(self.clean_df)
        duplicate_count = raw_count - rejected_count - clean_count

        self.assertEqual(
            raw_count,
            rejected_count + duplicate_count + clean_count
        )

    def test_control_example(self):
        test_df = pd.DataFrame({
            "record_id": ["TEST-1", "TEST-2", "TEST-3"],
            "observed_at": pd.to_datetime([
                "2026-01-01",
                "2026-01-02",
                "2026-01-03"
            ]),
            "group": ["group-1", "group-1", "group-1"],
            "x": [1, 2, 3],
            "y": [10, None, 30]
        })

        mean_y, std_y = calculate_numpy_stats(test_df)

        self.assertAlmostEqual(mean_y, 20.0)
        self.assertAlmostEqual(std_y, 10.0)

        summary = create_group_summary(test_df, 30)

        self.assertEqual(summary.iloc[0]["rows"], 3)
        self.assertEqual(summary.iloc[0]["known_y"], 2)
        self.assertEqual(summary.iloc[0]["missing_y"], 1)
        self.assertEqual(summary.iloc[0]["above_count"], 1)

        correlation = calculate_correlation(test_df)

        self.assertEqual(correlation["overall"]["pairs"], 2)
        self.assertIsNone(correlation["overall"]["r"])
        self.assertEqual(
            correlation["overall"]["status"],
            "insufficient_data"
        )


if __name__ == "__main__":
    unittest.main()

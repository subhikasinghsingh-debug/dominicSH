import unittest

from demo_data import grade_for_marks


class GradingScaleTests(unittest.TestCase):
    def test_grade_boundaries_are_consistent(self):
        cases = (
            (90, 100, "A+"),
            (89, 100, "B"),
            (80, 100, "B"),
            (79, 100, "C"),
            (70, 100, "C"),
            (69, 100, "D"),
            (60, 100, "D"),
            (59, 100, "E"),
            (16, 20, "B"),
        )
        for marks, maximum, expected in cases:
            with self.subTest(marks=marks, maximum=maximum):
                self.assertEqual(grade_for_marks(marks, maximum), expected)

    def test_zero_maximum_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "greater than zero"):
            grade_for_marks(0, 0)


if __name__ == "__main__":
    unittest.main()

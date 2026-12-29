"""Cases that reviews of this tool found wrong, in tests/cases/review.json. "want" is the text that has to stand
in what is listed as started, "unread" where an item to read yourself has to say so, or "quiet" where nothing is left
to read. Nothing in these repos is run."""
import json
import os
import unittest

from .view import report


class Review(unittest.TestCase):
    def test_cases(self):
        with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "cases", "review.json"), encoding="utf-8") as f:
            cases = json.load(f)
        self.assertGreater(len(cases), 70)
        for case in cases:
            with self.subTest(case["name"]):
                rep = report(case["files"])
                started = json.dumps([[s["files"], s["command"], s["then"]] for s in rep.starts]).replace("[.]", ".")
                if case["want"] == "quiet":
                    self.assertEqual(rep.gaps, [])
                elif case["want"].startswith("unread"):       # "unread:name" where the item has to be about that file
                    self.assertTrue([g for g in rep.gaps if case["want"][7:] in str(g)])
                else:
                    self.assertIn(case["want"], started)


if __name__ == "__main__":
    unittest.main()

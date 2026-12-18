import math
import unittest

import passgen


class GeneratorTests(unittest.TestCase):
    def test_length_and_types(self):
        for _ in range(200):
            pw, _ = passgen.generate_password(12)
            self.assertEqual(len(pw), 12)
            self.assertTrue(any(c in passgen.LOWER for c in pw))
            self.assertTrue(any(c in passgen.UPPER for c in pw))
            self.assertTrue(any(c in passgen.DIGITS for c in pw))
            self.assertTrue(any(c in passgen.SYMBOLS for c in pw))

    def test_excludes_ambiguous(self):
        for _ in range(100):
            pw, _ = passgen.generate_password(40, exclude_ambiguous=True)
            self.assertFalse(set(pw) & passgen.AMBIGUOUS)

    def test_uniqueness(self):
        self.assertEqual(len({passgen.generate_password(16)[0] for _ in range(500)}), 500)

    def test_entropy(self):
        _, bits = passgen.generate_password(10, upper=False, digits=False, symbols=False)
        self.assertAlmostEqual(bits, 10 * math.log2(26))

    def test_errors(self):
        for kw in ({"length": 4}, {"lower": False, "upper": False, "digits": False, "symbols": False}):
            with self.assertRaises(ValueError):
                passgen.generate_password(**kw)

    def test_passphrase(self):
        pw, bits = passgen.generate_passphrase(5, "-")
        self.assertEqual(len(pw.split("-")), 5)
        self.assertAlmostEqual(bits, 5 * math.log2(len(passgen.WORDS)))


class AnalyzerTests(unittest.TestCase):
    def test_common_is_very_weak(self):
        for pw in ("password", "P@ssw0rd", "123456", "Qwerty123"):
            self.assertLessEqual(passgen.analyze(pw)["score"], 1, pw)

    def test_patterns_flagged(self):
        self.assertTrue(passgen.analyze("aaabbb2019")["issues"])

    def test_generated_is_strong(self):
        pw, _ = passgen.generate_password(20)
        self.assertGreaterEqual(passgen.analyze(pw)["score"], 3)

    def test_word_number_symbol_pattern(self):
        for pw in ("Summer2024!", "Cricket@123", "Welcome1"):
            self.assertLessEqual(passgen.analyze(pw)["score"], 1, pw)

    def test_empty(self):
        with self.assertRaises(ValueError):
            passgen.analyze("")


if __name__ == "__main__":
    unittest.main()

"""Password generation (cryptographically secure) and strength analysis."""
import math
import os
import re
import secrets

LOWER = "abcdefghijklmnopqrstuvwxyz"
UPPER = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
DIGITS = "0123456789"
SYMBOLS = "!@#$%^&*()-_=+[]{};:,.?/"
AMBIGUOUS = set("O0oIl1|")

with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "eff_large_wordlist.txt")) as _f:
    WORDS = sorted({w.strip() for w in _f if w.strip()})  # EFF large wordlist (CC BY 3.0)

COMMON = {"password", "123456", "12345678", "123456789", "qwerty", "abc123", "letmein", "welcome", "admin",
          "iloveyou", "monkey", "dragon", "football", "baseball", "master", "login", "princess", "sunshine",
          "shadow", "superman", "trustno1", "passw0rd", "starwars", "hello", "freedom", "whatever", "qazwsx",
          "111111", "000000", "1234", "12345", "1234567", "1234567890", "password1", "admin123", "root",
          "test", "guest", "default", "changeme", "ashley", "michael", "jordan", "cricket", "india", "pune"}
KEYBOARD = ["qwerty", "asdf", "zxcv", "1qaz", "qazwsx", "poiuy", "lkjh", "mnbv", "1234", "4321"]
LEET = str.maketrans({"@": "a", "$": "s", "!": "i", "0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t"})


def _pool(options, exclude_ambiguous):
    sets = []
    for key, chars in (("lower", LOWER), ("upper", UPPER), ("digits", DIGITS), ("symbols", SYMBOLS)):
        if options.get(key):
            c = "".join(ch for ch in chars if not (exclude_ambiguous and ch in AMBIGUOUS))
            if c:
                sets.append(c)
    return sets


def generate_password(length=16, lower=True, upper=True, digits=True, symbols=True, exclude_ambiguous=False):
    sets = _pool(dict(lower=lower, upper=upper, digits=digits, symbols=symbols), exclude_ambiguous)
    if not sets:
        raise ValueError("Select at least one character type.")
    if not 8 <= length <= 128:
        raise ValueError("Length must be between 8 and 128.")
    if length < len(sets):
        raise ValueError("Length is too short for the selected character types.")
    pool = "".join(sets)
    chars = [secrets.choice(s) for s in sets]            # guarantee one of each chosen type
    chars += [secrets.choice(pool) for _ in range(length - len(chars))]
    secrets.SystemRandom().shuffle(chars)
    pw = "".join(chars)
    return pw, length * math.log2(len(pool))


def generate_passphrase(words=5, separator="-", capitalize=False, add_number=False):
    if not 3 <= words <= 10:
        raise ValueError("Use between 3 and 10 words.")
    picked = [secrets.choice(WORDS) for _ in range(words)]
    if capitalize:
        picked = [w.capitalize() for w in picked]
    entropy = words * math.log2(len(WORDS))
    pw = separator.join(picked)
    if add_number:
        pw += separator + str(secrets.randbelow(100))
        entropy += math.log2(100)
    return pw, entropy


def crack_time(bits, guesses_per_sec=1e10):
    """Average time to brute force offline against a fast hash (10 billion guesses/s)."""
    secs = (2 ** min(bits, 200)) / 2 / guesses_per_sec
    for unit, size in (("year", 31557600), ("day", 86400), ("hour", 3600), ("minute", 60)):
        if secs >= size:
            n = secs / size
            if unit == "year" and n >= 1e9:
                return "billions of years" if n < 1e12 else "longer than the age of the universe"
            if unit == "year" and n >= 1e6:
                return f"{n / 1e6:.0f} million years"
            if unit == "year" and n >= 1000:
                return f"{n:,.0f} years"
            return f"{n:.0f} {unit}{'s' if round(n) != 1 else ''}"
    return "instantly" if secs < 1 else f"{secs:.0f} seconds"


def rating(bits):
    for limit, label, score in ((28, "Very weak", 0), (36, "Weak", 1), (60, "Fair", 2), (80, "Strong", 3)):
        if bits < limit:
            return label, score
    return "Very strong", 4


def analyze(pw):
    """Estimate strength of a user-supplied password and explain what is wrong with it."""
    if not pw:
        raise ValueError("Enter a password to analyze.")
    size = 0
    size += 26 if re.search(r"[a-z]", pw) else 0
    size += 26 if re.search(r"[A-Z]", pw) else 0
    size += 10 if re.search(r"\d", pw) else 0
    size += 33 if re.search(r"[ -/:-@\[-`{-~]", pw) else 0
    size += 100 if re.search(r"[^\x00-\x7f]", pw) else 0
    bits = len(pw) * math.log2(max(size, 2))
    issues, tips = [], []
    low = pw.lower()
    core = re.sub(r"[\d\W_]+$", "", low)
    if low in COMMON or low.translate(LEET) in COMMON or core in COMMON or core.translate(LEET) in COMMON:
        issues.append("Matches a very common password that attackers try first.")
        bits = min(bits, 12)
    if re.fullmatch(r"[A-Za-z]{3,12}\d{1,4}[\W_]?", pw) or re.fullmatch(r"[A-Za-z]{3,12}[\W_]\d{1,4}", pw):
        issues.append("Follows the predictable 'Word + numbers + symbol' pattern that cracking tools try early.")
        bits = min(bits, 30)
    if re.search(r"(.)\1{2,}", pw):
        issues.append("Contains a repeated character run (like 'aaa').")
        bits -= 8
    seq = "abcdefghijklmnopqrstuvwxyz0123456789"
    if any(seq[i:i + 4] in low or seq[i:i + 4][::-1] in low for i in range(len(seq) - 3)):
        issues.append("Contains a sequence such as 'abcd' or '1234'.")
        bits -= 8
    if any(k in low for k in KEYBOARD):
        issues.append("Contains a keyboard pattern such as 'qwerty'.")
        bits -= 8
    if re.search(r"(19|20)\d\d", pw):
        issues.append("Contains a year, which is easy to guess.")
        bits -= 6
    bits = min(max(bits, 2), 128)
    if len(pw) < 12:
        tips.append("Use at least 12 characters. Longer is better than complex.")
    if not re.search(r"[A-Z]", pw) or not re.search(r"[a-z]", pw):
        tips.append("Mix upper and lower case letters.")
    if not re.search(r"\d", pw):
        tips.append("Add digits.")
    if not re.search(r"[^A-Za-z0-9]", pw):
        tips.append("Add symbols, or switch to a long random passphrase.")
    if issues:
        tips.append("Replace it with a generated password or passphrase instead of patching this one.")
    label, score = rating(bits)
    return {"entropy": round(bits, 1), "rating": label, "score": score, "crack_time": crack_time(bits),
            "length": len(pw), "issues": issues, "tips": tips}

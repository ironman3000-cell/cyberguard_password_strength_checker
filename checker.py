import math
import re
import secrets
import string
from typing import Dict, List, Any, Tuple

# Curated list of common passwords and breached patterns
COMMON_PASSWORDS = {
    "123456", "password", "123456789", "12345678", "12345", "111111", "1234567",
    "sunshine", "qwerty", "iloveyou", "princess", "admin", "welcome", "football",
    "monkey", "charlie", "donald", "password1", "password123", "letmein", "master",
    "dragon", "baseball", "superman", "starwars", "login", "trustno1", "ninja",
    "freedom", "default", "shadow", "pass1234", "qwertyuiop", "asdfghjkl", "zxcvbnm",
    "123123", "654321", "testing", "computer", "internet", "secret", "hunter2",
    "mustang", "michael", "jessica", "hacker", "killer", "matrix", "access",
    "system", "whatever", "guest", "root", "toor", "oracle", "database"
}

KEYBOARD_PATTERNS = [
    "qwertyuiop", "asdfghjkl", "zxcvbnm",
    "qazwsxedcrfv", "1234567890", "0987654321"
]


def shannon_entropy(password: str) -> float:
    """Calculates the Shannon entropy of the string in bits."""
    if not password:
        return 0.0
    length = len(password)
    freq: Dict[str, int] = {}
    for char in password:
        freq[char] = freq.get(char, 0) + 1
    
    entropy = 0.0
    for count in freq.values():
        p = count / length
        entropy -= p * math.log2(p)
    return round(entropy * length, 2)


def pool_entropy(password: str) -> Tuple[float, int]:
    """Calculates the pool-based information entropy (E = L * log2(R))."""
    if not password:
        return 0.0, 0

    pool_size = 0
    has_lower = bool(re.search(r'[a-z]', password))
    has_upper = bool(re.search(r'[A-Z]', password))
    has_digits = bool(re.search(r'[0-9]', password))
    has_symbols = bool(re.search(r'[^a-zA-Z0-9]', password))

    if has_lower:
        pool_size += 26
    if has_upper:
        pool_size += 26
    if has_digits:
        pool_size += 10
    if has_symbols:
        pool_size += 32

    if pool_size == 0:
        return 0.0, 0

    entropy = len(password) * math.log2(pool_size)
    return round(entropy, 2), pool_size


def format_time(seconds: float) -> str:
    """Convert crack time in seconds into a human-readable duration."""
    if seconds < 0.001:
        return "Instant (< 1 millisecond)"
    if seconds < 1:
        return "Less than 1 second"
    if seconds < 60:
        return f"{int(seconds)} seconds"
    if seconds < 3600:
        mins = int(seconds / 60)
        return f"{mins} minute{'s' if mins != 1 else ''}"
    if seconds < 86400:
        hours = int(seconds / 3600)
        return f"{hours} hour{'s' if hours != 1 else ''}"
    if seconds < 31536000:
        days = int(seconds / 86400)
        return f"{days} day{'s' if days != 1 else ''}"
    if seconds < 31536000 * 100:
        years = int(seconds / 31536000)
        return f"{years} year{'s' if years != 1 else ''}"
    if seconds < 31536000 * 1000000:
        thousands = int(seconds / (31536000 * 1000))
        return f"{thousands:,} thousand years"
    if seconds < 31536000 * 1000000000:
        millions = int(seconds / (31536000 * 1000000))
        return f"{millions:,} million years"
    billions = int(seconds / (31536000 * 1000000000))
    return f"{billions:,} billion years"


def find_sequential_patterns(password: str) -> List[str]:
    """Detects sequential numbers, alphabetic sequences, or keyboard walks."""
    found = []
    lower_pwd = password.lower()

    # Sequential digits (e.g. 1234, 4321)
    for i in range(len(password) - 2):
        chunk = password[i:i+3]
        if chunk.isdigit():
            d1, d2, d3 = int(chunk[0]), int(chunk[1]), int(chunk[2])
            if (d2 == d1 + 1 and d3 == d2 + 1) or (d2 == d1 - 1 and d3 == d2 - 1):
                found.append(f"Sequential digits ('{chunk}')")
                break

    # Sequential letters (e.g. abc, xyz)
    for i in range(len(lower_pwd) - 2):
        chunk = lower_pwd[i:i+3]
        if chunk.isalpha():
            c1, c2, c3 = ord(chunk[0]), ord(chunk[1]), ord(chunk[2])
            if (c2 == c1 + 1 and c3 == c2 + 1) or (c2 == c1 - 1 and c3 == c2 - 1):
                found.append(f"Alphabetical sequence ('{chunk}')")
                break

    # Keyboard walks
    for pattern in KEYBOARD_PATTERNS:
        for i in range(len(pattern) - 3):
            sub = pattern[i:i+4]
            if sub in lower_pwd or sub[::-1] in lower_pwd:
                found.append(f"Keyboard pattern ('{sub}')")
                break

    # Repeated characters (3 or more like 'aaa', '111')
    repeats = re.findall(r'(.)\1{2,}', password)
    if repeats:
        found.append(f"Repeated characters ('{repeats[0]}...')")

    return list(dict.fromkeys(found))


def evaluate_password_strength(password: str) -> Dict[str, Any]:
    """Evaluates the comprehensive strength of a password."""
    if not password:
        return {
            "score": 0,
            "level": "Empty",
            "color": "#9ca3af",
            "entropy": 0.0,
            "pool_size": 0,
            "crack_time_offline": "Instant",
            "crack_time_online": "Instant",
            "checklist": {
                "length_8": False,
                "length_12": False,
                "has_lowercase": False,
                "has_uppercase": False,
                "has_digit": False,
                "has_symbol": False
            },
            "warnings": [],
            "suggestions": ["Type a password to evaluate its security level."]
        }

    length = len(password)
    has_lower = bool(re.search(r'[a-z]', password))
    has_upper = bool(re.search(r'[A-Z]', password))
    has_digits = bool(re.search(r'[0-9]', password))
    has_symbols = bool(re.search(r'[^a-zA-Z0-9]', password))

    checklist = {
        "length_8": length >= 8,
        "length_12": length >= 12,
        "has_lowercase": has_lower,
        "has_uppercase": has_upper,
        "has_digit": has_digits,
        "has_symbol": has_symbols
    }

    warnings = []
    suggestions = []

    # Check common dictionary passwords
    clean_pwd = password.strip().lower()
    is_common = clean_pwd in COMMON_PASSWORDS or any(clean_pwd == cp for cp in COMMON_PASSWORDS)

    if is_common:
        warnings.append("This is an extremely common, easily crackable password!")

    # Pattern analysis
    patterns = find_sequential_patterns(password)
    for p in patterns:
        warnings.append(f"Predictable sequence detected: {p}")

    # Entropy calculation
    ent, pool_size = pool_entropy(password)

    # Base score computation (0-100 scale)
    score = 0

    # Length contribution (up to 40 pts)
    if length >= 16:
        score += 40
    elif length >= 12:
        score += 30
    elif length >= 8:
        score += 20
    elif length >= 6:
        score += 10
    else:
        score += 5

    # Character variety contribution (up to 35 pts)
    variety_count = sum([has_lower, has_upper, has_digits, has_symbols])
    if variety_count == 4:
        score += 35
    elif variety_count == 3:
        score += 25
    elif variety_count == 2:
        score += 15
    elif variety_count == 1:
        score += 5

    # Entropy bonus (up to 25 pts)
    if ent >= 80:
        score += 25
    elif ent >= 60:
        score += 20
    elif ent >= 40:
        score += 15
    elif ent >= 28:
        score += 10
    else:
        score += 5

    # Penalties
    if is_common:
        score = min(score, 10)
    
    if len(patterns) > 0:
        score = max(5, score - (len(patterns) * 15))

    if length < 8:
        score = min(score, 35)

    if variety_count == 1 and length < 12:
        score = min(score, 25)

    # Suggestions generation
    if length < 8:
        suggestions.append("Make your password at least 8 characters long (12+ is recommended).")
    elif length < 12:
        suggestions.append("Consider lengthening your password to 12 or more characters.")

    if not has_upper:
        suggestions.append("Add uppercase letters (e.g. A-Z).")
    if not has_lower:
        suggestions.append("Add lowercase letters (e.g. a-z).")
    if not has_digits:
        suggestions.append("Include at least one numerical digit (0-9).")
    if not has_symbols:
        suggestions.append("Include special symbols (e.g. !@#$%^&*).")

    if patterns:
        suggestions.append("Avoid consecutive characters, alphabetical sequences, and keyboard runs.")

    if not suggestions and score >= 85:
        suggestions.append("Excellent! This password is very robust and resistant to brute-force attacks.")
    elif not suggestions:
        suggestions.append("Good password. Adding more length or symbols will make it virtually uncrackable.")

    # Determine qualitative level and color
    if score >= 85:
        level = "Very Strong"
        color = "#10b981"  # Emerald
    elif score >= 70:
        level = "Strong"
        color = "#22c55e"  # Green
    elif score >= 50:
        level = "Moderate"
        color = "#eab308"  # Yellow / Amber
    elif score >= 30:
        level = "Weak"
        color = "#f97316"  # Orange
    else:
        level = "Very Weak"
        color = "#ef4444"  # Red

    # Real-world approximate crack time estimation
    # Effective guesses account for predictable patterns reducing search space
    # Offline (modern GPU rig, fast hash): ~100 billion guesses/sec (10^11)
    # Online (rate-limited login): ~10 guesses/sec
    try:
        combinations = pool_size ** length
        avg_guesses = combinations / 2
        if patterns:
            # Predictable sequences/repeats drastically shrink the effective search space
            avg_guesses = max(1.0, avg_guesses / (10 ** (len(patterns) * 3)))

        offline_rate = 100_000_000_000  # ~100 billion/sec (modern GPU cluster)
        online_rate = 10                # ~10/sec (rate-limited web login)

        if is_common:
            time_offline = 0.0001
            time_online = 0.1
        else:
            time_offline = avg_guesses / offline_rate
            time_online = avg_guesses / online_rate

        raw_offline = format_time(time_offline)
        raw_online = format_time(time_online)
        crack_time_offline = raw_offline if raw_offline.startswith("Instant") else f"~{raw_offline}"
        crack_time_online = raw_online if raw_online.startswith("Instant") else f"~{raw_online}"
    except OverflowError:
        crack_time_offline = "~Centuries (> 100 billion years)"
        crack_time_online = "~Centuries (> 100 billion years)"

    return {
        "score": min(100, max(0, score)),
        "level": level,
        "color": color,
        "entropy": ent,
        "pool_size": pool_size,
        "length": length,
        "crack_time_offline": crack_time_offline,
        "crack_time_online": crack_time_online,
        "checklist": checklist,
        "warnings": warnings,
        "suggestions": suggestions
    }


def generate_secure_password(
    length: int = 16,
    include_upper: bool = True,
    include_lower: bool = True,
    include_digits: bool = True,
    include_symbols: bool = True
) -> str:
    """Generates a cryptographically secure random password adhering to criteria."""
    length = max(6, min(64, length))
    
    pools = []
    guaranteed = []

    if include_lower:
        pools.append(string.ascii_lowercase)
        guaranteed.append(secrets.choice(string.ascii_lowercase))
    if include_upper:
        pools.append(string.ascii_uppercase)
        guaranteed.append(secrets.choice(string.ascii_uppercase))
    if include_digits:
        pools.append(string.digits)
        guaranteed.append(secrets.choice(string.digits))
    if include_symbols:
        symbols = "!@#$%^&*()_+-=[]{}|;:,.<>?"
        pools.append(symbols)
        guaranteed.append(secrets.choice(symbols))

    if not pools:
        # Fallback if everything unchecked
        pools.append(string.ascii_letters + string.digits)
        guaranteed.append(secrets.choice(string.ascii_letters))

    all_chars = "".join(pools)
    remaining_length = max(0, length - len(guaranteed))
    random_chars = [secrets.choice(all_chars) for _ in range(remaining_length)]
    
    combined = guaranteed + random_chars
    # Shuffle cryptographically using Fisher-Yates
    for i in range(len(combined) - 1, 0, -1):
        j = secrets.randbelow(i + 1)
        combined[i], combined[j] = combined[j], combined[i]

    return "".join(combined)

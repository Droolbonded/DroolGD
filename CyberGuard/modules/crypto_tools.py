"""
DroolGD – Cryptography & Hash Module
MD5/SHA1/SHA256 hashing, hash comparison, password strength checker,
dictionary crack simulation, encrypted file detection, and integrity verification.
"""

import os
import re
import hashlib
import base64
import string
import math
from pathlib import Path
from tabulate import tabulate
from colorama import Fore, Style

from .utils import (
    CONFIG, logger, print_header, print_section,
    hash_file, format_bytes, now_str
)

# Sample of common passwords for weakness check (trimmed for performance)
COMMON_PASSWORDS = {
    "password", "123456", "password1", "12345678", "qwerty", "abc123",
    "monkey", "1234567", "letmein", "trustno1", "dragon", "baseball",
    "iloveyou", "master", "sunshine", "ashley", "bailey", "passw0rd",
    "shadow", "123123", "654321", "superman", "michael", "football",
    "admin", "root", "toor", "pass", "test", "guest", "welcome",
}

# Extensions that indicate potentially encrypted/obfuscated files
ENCRYPTED_EXTENSIONS = {
    ".enc", ".crypt", ".locked", ".encrypted", ".gpg", ".pgp", ".aes",
    ".ransomware", ".crypted", ".crypto", ".vault", ".wnry", ".wncry",
    ".cerber", ".locky", ".zepto", ".thor", ".aaa", ".xyz", ".zzz",
}


class CryptoTools:
    """Hashing, password analysis, and cryptographic integrity tools."""

    # ── File Hashing ──────────────────────────────────────────────────────

    def hash_file_all(self, file_path: str) -> dict:
        """Compute MD5, SHA1, and SHA256 for a file."""
        result = {"path": file_path, "hashes": {}, "size": 0}
        if not os.path.isfile(file_path):
            result["error"] = "File not found"
            return result
        result["size"] = os.path.getsize(file_path)
        for algo in ("md5", "sha1", "sha256", "sha512"):
            h = hash_file(file_path, algo)
            if h:
                result["hashes"][algo] = h
        return result

    def hash_string(self, text: str) -> dict:
        """Compute multiple hashes of a string."""
        return {
            algo: hashlib.new(algo, text.encode("utf-8")).hexdigest()
            for algo in ("md5", "sha1", "sha256", "sha512")
        }

    # ── Hash Comparison ───────────────────────────────────────────────────

    def compare_hash(self, file_path: str, known_hash: str, algorithm: str = "sha256") -> dict:
        """Compare a file's hash against a known expected hash."""
        computed = hash_file(file_path, algorithm)
        match = computed and computed.lower() == known_hash.lower().strip()
        return {
            "file":      file_path,
            "algorithm": algorithm,
            "computed":  computed,
            "expected":  known_hash,
            "match":     match,
        }

    def compare_hashes_list(self, pairs: list[tuple[str, str]]) -> list[dict]:
        """Bulk compare (file_path, expected_sha256) pairs."""
        return [self.compare_hash(path, expected) for path, expected in pairs]

    # ── Password Strength ─────────────────────────────────────────────────

    def check_password_strength(self, password: str) -> dict:
        """Evaluate password strength and return a scored report."""
        score = 0
        issues = []
        suggestions = []

        length = len(password)
        has_lower  = bool(re.search(r"[a-z]", password))
        has_upper  = bool(re.search(r"[A-Z]", password))
        has_digit  = bool(re.search(r"\d", password))
        has_symbol = bool(re.search(r"[!@#$%^&*()_+\-=\[\]{};':\"\\|,.<>\/?]", password))

        if length >= 16:  score += 3
        elif length >= 12: score += 2
        elif length >= 8:  score += 1
        else:
            issues.append("Too short (< 8 characters)")
            suggestions.append("Use at least 16 characters")

        if has_lower:  score += 1
        else: issues.append("No lowercase letters"); suggestions.append("Add lowercase letters")

        if has_upper:  score += 1
        else: issues.append("No uppercase letters"); suggestions.append("Add uppercase letters")

        if has_digit:  score += 1
        else: issues.append("No digits"); suggestions.append("Add numbers")

        if has_symbol: score += 2
        else: issues.append("No symbols"); suggestions.append("Add special characters (!@#...)")

        if password.lower() in COMMON_PASSWORDS:
            score = 0
            issues.append("Password is in common password list!")
            suggestions.append("Choose a completely different password")

        if re.search(r"(.)\1{2,}", password):
            score -= 1
            issues.append("Repeated characters detected")

        if re.search(r"(012|123|234|345|456|567|678|789|890|abc|bcd|cde|def)", password.lower()):
            score -= 1
            issues.append("Sequential characters detected")

        score = max(0, min(score, 10))

        if score >= 8:
            strength = "STRONG"
            color = Fore.GREEN
        elif score >= 5:
            strength = "MODERATE"
            color = Fore.YELLOW
        elif score >= 3:
            strength = "WEAK"
            color = Fore.RED
        else:
            strength = "VERY WEAK"
            color = Fore.RED + Style.BRIGHT

        entropy = self._calculate_entropy(password)

        return {
            "score":       score,
            "strength":    strength,
            "color":       color,
            "entropy":     entropy,
            "length":      length,
            "has_lower":   has_lower,
            "has_upper":   has_upper,
            "has_digit":   has_digit,
            "has_symbol":  has_symbol,
            "issues":      issues,
            "suggestions": suggestions,
        }

    def _calculate_entropy(self, password: str) -> float:
        """Estimate bit entropy based on character set size."""
        charset = 0
        if re.search(r"[a-z]", password): charset += 26
        if re.search(r"[A-Z]", password): charset += 26
        if re.search(r"\d", password):    charset += 10
        if re.search(r"[^a-zA-Z0-9]", password): charset += 32
        if charset == 0:
            return 0.0
        return len(password) * math.log2(charset)

    # ── Hash Cracking Simulation ──────────────────────────────────────────

    def crack_hash_simulation(self, target_hash: str, algorithm: str = "md5",
                               wordlist: list[str] | None = None) -> dict:
        """Dictionary attack simulation against a target hash."""
        words = wordlist or list(COMMON_PASSWORDS)
        target = target_hash.lower().strip()
        for word in words:
            attempt = hashlib.new(algorithm, word.encode("utf-8")).hexdigest()
            if attempt == target:
                return {
                    "cracked":    True,
                    "password":   word,
                    "algorithm":  algorithm,
                    "hash":       target,
                    "attempts":   words.index(word) + 1,
                }
        return {
            "cracked":   False,
            "algorithm": algorithm,
            "hash":      target,
            "attempts":  len(words),
        }

    def crack_hash_from_file(self, target_hash: str, wordlist_path: str,
                              algorithm: str = "md5") -> dict:
        """Dictionary attack from a wordlist file."""
        if not os.path.isfile(wordlist_path):
            return {"cracked": False, "error": "Wordlist file not found"}
        target = target_hash.lower().strip()
        attempts = 0
        try:
            with open(wordlist_path, "r", errors="ignore") as f:
                for line in f:
                    word = line.strip()
                    if not word:
                        continue
                    attempts += 1
                    attempt = hashlib.new(algorithm, word.encode("utf-8")).hexdigest()
                    if attempt == target:
                        return {
                            "cracked":   True,
                            "password":  word,
                            "algorithm": algorithm,
                            "hash":      target,
                            "attempts":  attempts,
                        }
        except IOError as e:
            return {"cracked": False, "error": str(e)}
        return {"cracked": False, "algorithm": algorithm, "hash": target, "attempts": attempts}

    # ── Encrypted File Detection ──────────────────────────────────────────

    def detect_encrypted_files(self, directory: str, max_files: int = 500) -> list[dict]:
        """Scan a directory for potentially encrypted or ransomware-encrypted files."""
        found = []
        count = 0
        try:
            for root, dirs, files in os.walk(directory):
                dirs[:] = [d for d in dirs if not d.startswith(".")]
                for fname in files:
                    if count >= max_files:
                        return found
                    fpath = os.path.join(root, fname)
                    ext = Path(fname).suffix.lower()
                    reasons = []

                    if ext in ENCRYPTED_EXTENSIONS:
                        reasons.append(f"Encrypted/ransomware extension: {ext}")

                    if not reasons:
                        # Heuristic: very high entropy in small file = encrypted/compressed
                        try:
                            if os.path.getsize(fpath) < 10 * 1024 * 1024:  # < 10MB
                                entropy = self._file_entropy(fpath)
                                if entropy > 7.8:
                                    reasons.append(f"High entropy ({entropy:.2f} bits/byte) — possibly encrypted")
                        except OSError:
                            pass

                    if reasons:
                        found.append({"path": fpath, "ext": ext, "reasons": reasons})
                    count += 1
        except (PermissionError, OSError):
            pass
        return found

    def _file_entropy(self, path: str, sample_bytes: int = 8192) -> float:
        """Calculate Shannon entropy of a file sample."""
        try:
            with open(path, "rb") as f:
                data = f.read(sample_bytes)
            if not data:
                return 0.0
            freq = [0] * 256
            for byte in data:
                freq[byte] += 1
            n = len(data)
            entropy = 0.0
            for count in freq:
                if count > 0:
                    p = count / n
                    entropy -= p * math.log2(p)
            return entropy
        except OSError:
            return 0.0

    # ── File Integrity ────────────────────────────────────────────────────

    def verify_file_integrity(self, manifest: dict[str, str]) -> list[dict]:
        """Verify each file path against its expected SHA256 hash."""
        results = []
        for path, expected in manifest.items():
            current = hash_file(path, "sha256")
            status = "OK" if current == expected else ("MODIFIED" if current else "MISSING")
            results.append({
                "path":     path,
                "status":   status,
                "expected": expected,
                "current":  current or "N/A",
            })
        return results

    # ── Base64 Helpers ────────────────────────────────────────────────────

    def encode_base64(self, text: str) -> str:
        return base64.b64encode(text.encode()).decode()

    def decode_base64(self, b64_text: str) -> str:
        try:
            return base64.b64decode(b64_text).decode("utf-8", errors="replace")
        except Exception:
            return "[decode error]"

    # ── Display Methods ───────────────────────────────────────────────────

    def display_file_hashes(self, file_path: str) -> None:
        print_header(f"HASH ANALYSIS: {os.path.basename(file_path)}")
        result = self.hash_file_all(file_path)
        if "error" in result:
            print(f"{Fore.RED}{result['error']}{Style.RESET_ALL}")
            return
        print(f"  Path: {result['path']}")
        print(f"  Size: {format_bytes(result['size'])}\n")
        for algo, val in result["hashes"].items():
            print(f"  {Fore.CYAN}{algo.upper():<8}{Style.RESET_ALL} {val}")

    def display_password_strength(self, password: str) -> None:
        print_header("PASSWORD STRENGTH CHECKER")
        result = self.check_password_strength(password)
        bar = "█" * result["score"] + "░" * (10 - result["score"])
        print(f"  Strength:  {result['color']}{result['strength']}{Style.RESET_ALL}")
        print(f"  Score:     [{result['color']}{bar}{Style.RESET_ALL}] {result['score']}/10")
        print(f"  Entropy:   {result['entropy']:.1f} bits")
        print(f"  Length:    {result['length']} characters")
        print(f"  Char Sets: "
              f"{'a-z ' if result['has_lower'] else '    '}"
              f"{'A-Z ' if result['has_upper'] else '    '}"
              f"{'0-9 ' if result['has_digit'] else '    '}"
              f"{'!@# ' if result['has_symbol'] else '    '}")
        if result["issues"]:
            print(f"\n  {Fore.RED}Issues:{Style.RESET_ALL}")
            for i in result["issues"]:
                print(f"    ✗ {i}")
        if result["suggestions"]:
            print(f"\n  {Fore.CYAN}Suggestions:{Style.RESET_ALL}")
            for s in result["suggestions"]:
                print(f"    → {s}")

    def display_encrypted_scan(self, directory: str) -> None:
        print_header(f"ENCRYPTED FILE SCAN: {directory}")
        if not os.path.exists(directory):
            print(f"{Fore.YELLOW}Directory not found: {directory}{Style.RESET_ALL}")
            return
        found = self.detect_encrypted_files(directory)
        if not found:
            print(f"{Fore.GREEN}✓ No encrypted/suspicious files found.{Style.RESET_ALL}")
            return
        print(f"{Fore.YELLOW}⚠ Found {len(found)} potentially encrypted file(s):{Style.RESET_ALL}\n")
        rows = [[f["path"][-55:], f["ext"], "; ".join(f["reasons"])] for f in found[:30]]
        print(tabulate(rows, headers=["Path", "Ext", "Reason"], tablefmt="fancy_grid"))

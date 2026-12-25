from __future__ import annotations
import math
import numpy as np
from urllib.parse import urlsplit
import re
import pprint

class Features:
    IPV4_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")
    def __init__(self, url: str) -> None:
        self.url = str(url or "").strip()
        self.suspicious_keywords = ["login", "verify", "update", "secure", "account",
                                     "bank", "paypal", "signin", "free", "bonus"]
        tokens = re.split(r'[./?=&\-_]', str(self.url))
        self.valid_tokens = [t for t in tokens if len(t) > 0]

    def length_features(self: Features) -> dict[str, float|int]:
        has_scheme = int("://" in self.url)
        normalized = self.url if has_scheme else "http://" + self.url
        raw_len = len(self.url)

        parse_error = 0
        domain = path = query = fragment = netloc = ""
        has_port = 0

        try:
            split = urlsplit(normalized)
            domain = split.hostname or ""
            path = split.path or ""
            query = split.query or ""
            fragment = split.fragment or ""
            has_port = int(split.port is not None)
        except ValueError:
            parse_error = 1
            rest = normalized.split("://", 1)[1]
            authority = rest.split("/", 1)[0]
            domain = authority.split("@")[-1]

        return {
            "has_scheme": has_scheme,
            "raw_len": raw_len, 
            "parse_error": parse_error,
            "domain_length": len(domain),
            "path_length": len(path),
            "query_length": len(query),
            "fragment_length": len(fragment),
            "domain_url_ratio": len(domain) / raw_len if raw_len > 0 else 0,
            "path_url_ratio": len(path) / raw_len if raw_len > 0 else 0,
            "query_url_ratio": len(query) / raw_len if raw_len > 0 else 0,
            "fragment_url_ratio": len(fragment) / raw_len if raw_len > 0 else 0,
            "has_user_info": int("@" in split.netloc),
            "has_port": has_port,
            "is_ip_host": int(bool(self.IPV4_RE.match(domain)))
        }

    def char_features(self: Features) -> dict[str, float|int]:
        return {
            'num_digits': sum(c.isdigit() for c in self.url),
            'num_letters': sum(c.isalpha() for c in self.url),
            'num_special_chars': sum(not c.isalnum() for c in self.url),
            'num_dots': self.url.count('.'),
            'num_ampersands': self.url.count('&'),
            'num_hashes': self.url.count('#'),
            'num_slashes': self.url.count('/'),
            'num_question_marks': self.url.count('?')
        }
    def token_features(self: Features) -> dict[str, float|int]:
        if len(self.valid_tokens) == 0:
            return {
                "num_tokens": 0,
                "avg_token_length": 0,
                "longest_token_length": 0
            }
        return {
            "num_tokens": len(self.valid_tokens),
            "avg_token_length": np.mean([len(t) for t in self.valid_tokens]),
            "longest_token_length": max([len(t) for t in self.valid_tokens])
        }

    def keyword_features(self: Features) -> dict[str, int]:
        return {
            f'has_{keyword}': int(any(keyword in token.lower() for token in self.valid_tokens))
              for keyword in self.suspicious_keywords
        }

    def shannon_entropy(self: Features) -> float:
        if not self.url:
            return 0.0
        n = len(self.url)
        counts = {c: self.url.count(c) for c in set(self.url)}
        return -sum((cnt / n) * math.log2(cnt / n) for cnt in counts.values())

    def entropy_features(self: Features) -> dict[str, float]:
        return {
            'shannon_entropy': self.shannon_entropy()
        }

    def extract_all_features(self: Features) -> dict[str, float|int]:
        features = {}
        features.update(self.length_features())
        features.update(self.char_features())
        features.update(self.token_features())
        features.update(self.keyword_features())
        features.update(self.entropy_features())
        return features

if __name__ == "__main__":
    url = "https://www.example.com/path/to/page?name=ferret&color=purple#section1"
    features = Features(url)
    all_features = features.extract_all_features()
    pprint.pprint(all_features)
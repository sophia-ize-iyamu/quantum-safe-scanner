"""Crypto libraries named in dependency files."""

import re

_FILES = {
    "requirements.txt": "Python", "pyproject.toml": "Python", "pipfile": "Python",
    "setup.py": "Python", "setup.cfg": "Python",
    "package.json": "JavaScript",
    "go.mod": "Go",
    "pom.xml": "Java", "build.gradle": "Java", "build.gradle.kts": "Java",
    "gemfile": "Ruby",
    "composer.json": "PHP",
    "cargo.toml": "Rust",
}

# (library, ecosystem, ships post-quantum algorithms)
LIBRARIES = [
    ("cryptography", "Python", False), ("pycryptodome", "Python", False), ("pycryptodomex", "Python", False),
    ("pycrypto", "Python", False), ("rsa", "Python", False), ("ecdsa", "Python", False),
    ("paramiko", "Python", False), ("pyjwt", "Python", False), ("python-jose", "Python", False),
    ("pyopenssl", "Python", False), ("pynacl", "Python", False), ("liboqs-python", "Python", True),
    ("node-forge", "JavaScript", False), ("jsonwebtoken", "JavaScript", False), ("node-rsa", "JavaScript", False),
    ("elliptic", "JavaScript", False), ("jose", "JavaScript", False), ("tweetnacl", "JavaScript", False),
    ("crypto-js", "JavaScript", False), ("@noble/curves", "JavaScript", False),
    ("@noble/post-quantum", "JavaScript", True),
    ("golang.org/x/crypto", "Go", False), ("github.com/cloudflare/circl", "Go", True),
    ("bcprov", "Java", False), ("bcpkix", "Java", False), ("jjwt", "Java", False), ("nimbus-jose-jwt", "Java", False),
    ("rbnacl", "Ruby", False), ("jwt", "Ruby", False),
    ("phpseclib", "PHP", False), ("firebase/php-jwt", "PHP", False),
    ("ring", "Rust", False), ("rsa", "Rust", False), ("ed25519-dalek", "Rust", False),
    ("x25519-dalek", "Rust", False), ("p256", "Rust", False), ("pqcrypto", "Rust", True),
    ("oqs", "Rust", True), ("ml-kem", "Rust", True), ("ml-dsa", "Rust", True),
    ("BouncyCastle.Cryptography", ".NET", False),
]


def ecosystem(filename):
    name = filename.lower()
    if name in _FILES:
        return _FILES[name]
    if name.startswith("requirements") and name.endswith(".txt"):
        return "Python"
    if name.endswith(".csproj"):
        return ".NET"
    return ""


def is_manifest(filename):
    return bool(ecosystem(filename))


def find_libraries(text, rel, filename):
    eco = ecosystem(filename)
    found = []
    for name, lib_eco, post_quantum in LIBRARIES:
        if lib_eco != eco:
            continue
        m = re.search(r"(?<![\w./@-])" + re.escape(name) + r"(?!\w)", text, re.I)
        if m:
            found.append({
                "library": name,
                "ecosystem": eco,
                "file": rel,
                "line": text.count("\n", 0, m.start()) + 1,
                "post_quantum": post_quantum,
            })
    return found

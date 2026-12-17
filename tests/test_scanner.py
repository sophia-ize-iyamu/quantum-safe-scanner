import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from qsscan import keys
from qsscan.cli import main
from qsscan.report import to_cbom, to_markdown
from qsscan.scanner import scan


def scan_files(files):
    """Write {relative path: text} into a temp folder and scan it."""
    tmp = tempfile.TemporaryDirectory()
    root = Path(tmp.name)
    for rel, text in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(text, bytes):
            path.write_bytes(text)
        else:
            path.write_text(text, encoding="utf-8")
    result = scan(root)
    tmp.cleanup()
    return result


def families(result, file=None):
    return {f.family for f in result.findings if file is None or f.file == file}


class LanguageRules(unittest.TestCase):
    def test_python_rsa_md5(self):
        r = scan_files({"a.py": "k = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"
                                "h = hashlib.md5(b'x')\n"})
        self.assertEqual(families(r), {"RSA", "MD5"})
        self.assertTrue(all(f.priority == "P1" for f in r.findings))

    def test_javascript_ecdh_and_jwt(self):
        r = scan_files({"s.js": "const e = crypto.createECDH('prime256v1');\n"
                                "jwt.sign(p, k, { algorithm: 'RS256' });\n"})
        self.assertEqual(families(r), {"ECDH", "RSA"})
        jwt = next(f for f in r.findings if f.family == "RSA")
        self.assertEqual(jwt.priority, "P2")  # a JWT signature, not key exchange

    def test_java_signature_is_p2_and_keygen_is_p1(self):
        r = scan_files({"S.java": 'KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");\n'
                                  'Signature s = Signature.getInstance("SHA256withRSA");\n'})
        by_line = {f.line: f.priority for f in r.findings}
        self.assertEqual(by_line, {1: "P1", 2: "P2"})
        signature = next(f for f in r.findings if f.line == 2)
        self.assertTrue(signature.replace_with.startswith("ML-DSA"))

    def test_go_hybrid_is_quantum_safe(self):
        r = scan_files({"t.go": "CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256},\n"})
        self.assertEqual(families(r), {"Hybrid post-quantum key exchange", "X25519", "ECDH"})
        hybrid = next(f for f in r.findings if f.family.startswith("Hybrid"))
        self.assertEqual(hybrid.priority, "OK")

    def test_ecdsa_line_does_not_also_report_bare_curve(self):
        r = scan_files({"w.go": "key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)\n"})
        self.assertEqual(families(r), {"ECDSA"})

    def test_csharp_and_openssl_c(self):
        r = scan_files({"a.cs": "using var rsa = RSA.Create(2048);\nvar e = ECDiffieHellman.Create();\n",
                        "b.c": "EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);\nconst EVP_MD *m = EVP_sha1();\n"})
        self.assertEqual(families(r, "a.cs"), {"RSA", "ECDH"})
        self.assertEqual(families(r, "b.c"), {"RSA", "SHA-1"})

    def test_post_quantum_markers(self):
        r = scan_files({"pq.go": "dk, err := mlkem.GenerateKey768()\n",
                        "pq.cs": "using MLDsa key = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65);\n"})
        self.assertEqual(families(r, "pq.go"), {"ML-KEM"})
        self.assertEqual(families(r, "pq.cs"), {"ML-DSA"})


class ConfigRules(unittest.TestCase):
    def test_nginx_curves_and_ciphers(self):
        r = scan_files({"nginx.conf": "ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;\n"
                                      "ssl_ciphers ECDHE-RSA-AES128-GCM-SHA256:DHE-RSA-AES128-GCM-SHA256;\n"})
        line1 = {f.family for f in r.findings if f.line == 1}
        line2 = {f.family for f in r.findings if f.line == 2}
        self.assertEqual(line1, {"Hybrid post-quantum key exchange", "X25519", "ECDH"})
        self.assertEqual(line2, {"ECDH", "DH"})

    def test_hybrid_only_curve_list_is_clean(self):
        r = scan_files({"nginx.conf": "ssl_ecdh_curve X25519MLKEM768;\n"})
        self.assertEqual(families(r), {"Hybrid post-quantum key exchange"})

    def test_sshd_config(self):
        r = scan_files({"sshd_config": "HostKeyAlgorithms ssh-ed25519,rsa-sha2-512\n"
                                       "KexAlgorithms mlkem768x25519-sha256,curve25519-sha256\n"})
        self.assertEqual({f.family for f in r.findings if f.line == 1}, {"EdDSA", "RSA"})
        self.assertEqual({f.family for f in r.findings if f.line == 2}, {"Hybrid post-quantum key exchange", "X25519"})

    def test_terraform_and_jwk(self):
        r = scan_files({"main.tf": 'resource "tls_private_key" "k" {\n  algorithm = "RSA"\n}\n',
                        "jwks.json": '{"keys": [{"kty": "EC", "crv": "P-256"}]}\n'})
        self.assertEqual(families(r, "main.tf"), {"RSA"})
        self.assertEqual(families(r, "jwks.json"), {"Elliptic curve (ECC)"})


class KeyFiles(unittest.TestCase):
    def test_private_key_is_flagged_and_not_read(self):
        body = "MIIEowIBAAKCAQEA" + "A" * 120
        r = scan_files({"secrets/server.key": f"-----BEGIN RSA PRIVATE KEY-----\n{body}\n-----END RSA PRIVATE KEY-----\n"})
        self.assertEqual(families(r), {"Private key in repository", "RSA"})
        self.assertTrue(all(body not in f.snippet for f in r.findings))
        self.assertTrue(all(f.priority == "P1" for f in r.findings))

    @unittest.skipUnless(keys.HAVE_CRYPTOGRAPHY, "needs the cryptography package")
    def test_public_key_is_parsed(self):
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        pub = ec.generate_private_key(ec.SECP384R1()).public_key()
        pem = pub.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        r = scan_files({"keys/api.pem": pem.decode()})
        self.assertEqual(len(r.findings), 1)
        self.assertEqual(r.findings[0].family, "Elliptic curve (ECC)")
        self.assertIn("secp384r1", r.findings[0].snippet)

    def test_unparseable_public_block_needs_review(self):
        r = scan_files({"cert.pem": "-----BEGIN CERTIFICATE-----\nnot-base64\n-----END CERTIFICATE-----\n"})
        self.assertEqual(families(r), {"Key or certificate (type not checked)"})


class FolderHandling(unittest.TestCase):
    def test_skips_vendor_folders_and_binary_files(self):
        r = scan_files({"node_modules/lib/x.js": "crypto.createECDH('prime256v1')\n",
                        "blob.py": b"\x00\x01rsa.generate_private_key(",
                        "ok.py": "x = 1\n"})
        self.assertEqual(r.findings, [])
        self.assertEqual(r.files_scanned, 1)
        self.assertEqual(r.files_skipped, 1)

    def test_plain_words_are_not_findings(self):
        r = scan_files({"notes.py": "# A string about Falcon players and an arsenal of ideas.\n"
                                    "description = 'ring of keys, disk usage'\n"})
        self.assertEqual(r.findings, [])

    def test_dependency_inventory(self):
        r = scan_files({"requirements.txt": "cryptography>=42\nflask\n",
                        "package.json": '{"dependencies": {"jsonwebtoken": "^9", "@noble/post-quantum": "^0.2"}}\n'})
        libs = {(lib["library"], lib["post_quantum"]) for lib in r.libraries}
        self.assertEqual(libs, {("cryptography", False), ("jsonwebtoken", False), ("@noble/post-quantum", True)})


class Outputs(unittest.TestCase):
    def setUp(self):
        self.result = scan_files({"a.py": "k = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n",
                                  "t.go": "x := []tls.CurveID{tls.X25519MLKEM768}\n",
                                  "requirements.txt": "cryptography\n"})

    def test_cbom_shape(self):
        bom = to_cbom(self.result)
        self.assertEqual((bom["bomFormat"], bom["specVersion"]), ("CycloneDX", "1.6"))
        crypto = [c for c in bom["components"] if c["type"] == "cryptographic-asset"]
        rsa = next(c for c in crypto if c["name"] == "RSA")
        self.assertEqual(rsa["cryptoProperties"]["algorithmProperties"]["nistQuantumSecurityLevel"], 0)
        self.assertEqual(rsa["evidence"]["occurrences"][0], {"location": "a.py", "line": 1,
                                                              "additionalContext": rsa["evidence"]["occurrences"][0]["additionalContext"]})
        self.assertTrue(any(c["type"] == "library" and c["name"] == "cryptography" for c in bom["components"]))
        json.dumps(bom)  # serializable

    def test_markdown_sections(self):
        md = to_markdown(self.result)
        for heading in ("## Summary", "## Fix first (P1)", "## Plan next (P2)", "## All findings",
                        "## Quantum-safe cryptography already in use", "## Limitations"):
            self.assertIn(heading, md)
        self.assertIn("a.py:1", md)

    def test_cli_exit_codes(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "a.py").write_text("k = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n")
            Path(tmp, "safe.py").write_text("x = 1\n")
            with redirect_stdout(io.StringIO()):
                self.assertEqual(main([tmp, "--fail-on", "vulnerable", "-q"]), 1)
                self.assertEqual(main([tmp, "--fail-on", "none", "-q"]), 0)
                self.assertEqual(main([str(Path(tmp, "safe.py")), "--fail-on", "vulnerable", "-q"]), 0)


if __name__ == "__main__":
    unittest.main()

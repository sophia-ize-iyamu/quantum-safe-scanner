"""Detection rules: one regular expression per known way code and config use an algorithm."""

import re
from dataclasses import dataclass, field

PY = (".py",)
JS = (".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx")
JAVA = (".java", ".kt", ".kts", ".scala", ".groovy")
GO = (".go",)
CS = (".cs",)
C = (".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh")
RB = (".rb",)
PHP = (".php",)
RS = (".rs",)
TF = (".tf", ".hcl")
CONF = (".conf", ".cnf", ".cfg", ".ini", ".yaml", ".yml", ".toml", ".properties", ".xml", ".json", ".env") + TF
CODE = PY + JS + JAVA + GO + CS + C + RB + PHP + RS
PEM = (".pem", ".crt", ".cer", ".key", ".pub", ".csr")

# Files without an extension that hold crypto settings; scanned as ".conf".
CONFIG_NAMES = {"sshd_config", "ssh_config", "authorized_keys", "known_hosts", "dockerfile"}

SCAN_EXTS = set(CODE) | set(CONF) | set(PEM)


@dataclass
class Rule:
    id: str
    family: str
    pattern: str
    exts: tuple = None  # None means every scanned text file
    use: str = ""       # overrides the family's default use
    regex: re.Pattern = field(init=False, repr=False)

    def __post_init__(self):
        self.regex = re.compile(self.pattern)

    def applies(self, kind: str) -> bool:
        return self.exts is None or kind in self.exts


_TLS_CURVE_KEYS = (r"(?i)\b(?:ssl_ecdh_curve|ssl-default-(?:bind|server)-curves|curves|groups|ecdh-curve"
                   r"|SSLOpenSSLConfCmd\s+(?:curves|groups))\b")
_TLS_CIPHER_KEYS = r"(?i)\b(?:ssl_ciphers|SSLCipherSuite|ssl-default-(?:bind|server)-ciphers|ciphers?)\b"
_SSH_START = r"(?:^|[\s,=\"'])"
_SSH_END = r"(?:-cert-v01@openssh\.com)?(?=$|[\s,\"'])"

RULES = [
    # RSA
    Rule("py-rsa-keygen", "RSA", r"\brsa\.generate_private_key\s*\(", PY),
    Rule("py-rsa-newkeys", "RSA", r"\brsa\.newkeys\s*\(", PY),
    Rule("py-rsa-encrypt", "RSA", r"\bpadding\.OAEP\s*\(|\bPKCS1_OAEP\.new\s*\(|\bPKCS1_v1_5\.new\s*\(", PY, "encryption"),
    Rule("py-rsa-pss", "RSA", r"\bpadding\.PSS\s*\(|\bpss\.new\s*\(", PY, "signature"),
    Rule("py-pycryptodome-rsa", "RSA", r"\bRSA\.(?:generate|import_key|importKey|construct)\s*\(", PY),
    Rule("py-paramiko-rsa", "RSA", r"\bparamiko\.RSAKey\b", PY, "signature"),
    Rule("js-rsa-keypair", "RSA", r"generateKeyPair(?:Sync)?\s*\(\s*['\"]rsa(?:-pss)?['\"]", JS),
    Rule("js-rsa-encrypt", "RSA", r"\b(?:publicEncrypt|privateDecrypt)\s*\(", JS, "encryption"),
    Rule("js-forge-rsa", "RSA", r"\bpki\.rsa\.", JS),
    Rule("js-node-rsa", "RSA", r"\bnew\s+NodeRSA\s*\(", JS),
    Rule("webcrypto-rsa", "RSA", r"['\"](?:RSA-OAEP|RSA-PSS|RSASSA-PKCS1-v1_5)['\"]", JS),
    Rule("jwt-rsa", "RSA", r"['\"](?:RS|PS)(?:256|384|512)['\"]", CODE + CONF, "signature"),
    Rule("java-rsa", "RSA", r'\b(?:KeyPairGenerator|KeyFactory|Cipher)\.getInstance\s*\(\s*"RSA', JAVA),
    Rule("java-rsa-sig", "RSA", r'"\w*with(?:RSA|RSA/PSS|RSAandMGF1)"', JAVA, "signature"),
    Rule("go-rsa", "RSA", r"\brsa\.(?:GenerateKey|GenerateMultiPrimeKey|EncryptOAEP|EncryptPKCS1v15|DecryptOAEP"
                          r"|DecryptPKCS1v15)\s*\(", GO),
    Rule("go-rsa-sig", "RSA", r"\brsa\.(?:SignPKCS1v15|SignPSS|VerifyPKCS1v15|VerifyPSS)\s*\(", GO, "signature"),
    Rule("go-pkcs1", "RSA", r"\bx509\.(?:ParsePKCS1PrivateKey|MarshalPKCS1PrivateKey|ParsePKCS1PublicKey"
                            r"|MarshalPKCS1PublicKey)\s*\(", GO),
    Rule("cs-rsa", "RSA", r"\bRSA\.Create\s*\(|\bnew\s+RSA(?:CryptoServiceProvider|Cng|OpenSsl)\s*\(", CS),
    Rule("c-rsa", "RSA", r"\b(?:RSA_generate_key(?:_ex)?|RSA_public_encrypt|RSA_private_decrypt|EVP_PKEY_RSA)\b", C),
    Rule("rb-rsa", "RSA", r"\bOpenSSL::PKey::RSA\b", RB),
    Rule("php-rsa", "RSA", r"\bOPENSSL_KEYTYPE_RSA\b|\bRSA::createKey\s*\(", PHP),
    Rule("rs-rsa", "RSA", r"\bRsa(?:Private|Public)Key::|\bRSA_PKCS1_\w+|\bRSA_PSS_\w+", RS),
    Rule("tf-rsa", "RSA", r'\balgorithm\s*=\s*"RSA"', TF),
    Rule("kms-rsa", "RSA", r"\bRSA_(?:2048|3072|4096)\b", CODE + CONF),
    Rule("jwk-rsa", "RSA", r'"kty"\s*:\s*"RSA"'),
    Rule("ssh-rsa", "RSA", _SSH_START + r"(?:ssh-rsa|rsa-sha2-(?:256|512))" + _SSH_END, None, "signature"),

    # Elliptic curves: ECDSA signatures, ECDH key agreement, and curve choices that could be either
    Rule("py-ec-keygen", "Elliptic curve (ECC)", r"\bec\.generate_private_key\s*\(|\bec\.SECP(?:256R1|384R1|521R1|256K1)\b", PY),
    Rule("py-ecdsa", "ECDSA", r"\bec\.ECDSA\s*\(|\bSigningKey\.generate\s*\(|\bparamiko\.ECDSAKey\b", PY),
    Rule("py-ecdh", "ECDH", r"\bec\.ECDH\s*\(", PY),
    Rule("py-pycryptodome-ecc", "Elliptic curve (ECC)", r"\bECC\.(?:generate|import_key)\s*\(", PY),
    Rule("js-ec-keypair", "Elliptic curve (ECC)", r"generateKeyPair(?:Sync)?\s*\(\s*['\"]ec['\"]", JS),
    Rule("js-ecdh", "ECDH", r"\bcreateECDH\s*\(", JS),
    Rule("webcrypto-ecdsa", "ECDSA", r"name\s*:\s*['\"]ECDSA['\"]", JS),
    Rule("webcrypto-ecdh", "ECDH", r"name\s*:\s*['\"]ECDH['\"]", JS),
    Rule("jwt-ecdsa", "ECDSA", r"['\"]ES(?:256K?|384|512)['\"]", CODE + CONF),
    Rule("java-ec", "Elliptic curve (ECC)", r'\b(?:KeyPairGenerator|KeyFactory)\.getInstance\s*\(\s*"EC"', JAVA),
    Rule("java-ecdsa", "ECDSA", r'"\w*withECDSA"', JAVA),
    Rule("java-ecdh", "ECDH", r'\bKeyAgreement\.getInstance\s*\(\s*"ECDHC?"', JAVA),
    Rule("go-ecdsa", "ECDSA", r"\becdsa\.(?:GenerateKey|Sign|SignASN1)\s*\(", GO),
    Rule("go-elliptic", "Elliptic curve (ECC)", r"\belliptic\.P(?:224|256|384|521)\s*\(", GO),
    Rule("go-ecdh", "ECDH", r"\becdh\.P(?:256|384|521)\s*\(|\btls\.Curve(?:P256|P384|P521)\b", GO),
    Rule("cs-ecdsa", "ECDSA", r"\bECDsa\.Create\s*\(", CS),
    Rule("cs-ecdh", "ECDH", r"\bECDiffieHellman\.Create\s*\(", CS),
    Rule("c-ec", "Elliptic curve (ECC)", r"\b(?:EC_KEY_new_by_curve_name|EC_KEY_generate_key|EVP_PKEY_EC"
                                         r"|NID_X9_62_prime256v1|NID_secp384r1|NID_secp521r1)\b", C),
    Rule("c-ecdh", "ECDH", r"\bECDH_compute_key\s*\(", C),
    Rule("c-ecdsa", "ECDSA", r"\bECDSA_(?:sign|do_sign|verify)\s*\(", C),
    Rule("rb-ec", "Elliptic curve (ECC)", r"\bOpenSSL::PKey::EC\b", RB),
    Rule("php-ec", "Elliptic curve (ECC)", r"\bOPENSSL_KEYTYPE_EC\b", PHP),
    Rule("rs-ecdsa", "ECDSA", r"\b(?:p256|p384|k256)::ecdsa\b|\bECDSA_P(?:256|384)_SHA(?:256|384)", RS),
    Rule("tf-ecdsa", "ECDSA", r'\balgorithm\s*=\s*"ECDSA"', TF),
    Rule("kms-ecc", "Elliptic curve (ECC)", r"\bECC_(?:NIST_P(?:256|384|521)|SECG_P256K1)\b", CODE + CONF),
    Rule("jwk-ec", "Elliptic curve (ECC)", r'"kty"\s*:\s*"EC"'),
    Rule("ssh-ecdsa", "ECDSA", _SSH_START + r"ecdsa-sha2-nistp(?:256|384|521)" + _SSH_END),
    Rule("ssh-kex-ecdh", "ECDH", r"\becdh-sha2-nistp(?:256|384|521)\b"),
    Rule("tls-curves", "ECDH", _TLS_CURVE_KEYS + r".*\b(?:prime256v1|secp256r1|secp384r1|secp521r1|P-256|P-384|P-521)\b",
         CONF),
    Rule("tls-ciphers-ecdhe", "ECDH", _TLS_CIPHER_KEYS + r".*\bECDHE", CONF),

    # Edwards curves: EdDSA signatures and X25519 key agreement
    Rule("py-eddsa", "EdDSA", r"\b(?:ed25519\.Ed25519PrivateKey|ed448\.Ed448PrivateKey)\b", PY),
    Rule("py-x25519", "X25519", r"\b(?:x25519\.X25519PrivateKey|x448\.X448PrivateKey)\b", PY),
    Rule("js-eddsa", "EdDSA", r"generateKeyPair(?:Sync)?\s*\(\s*['\"]ed(?:25519|448)['\"]|name\s*:\s*['\"]Ed25519['\"]", JS),
    Rule("js-x25519", "X25519", r"generateKeyPair(?:Sync)?\s*\(\s*['\"]x(?:25519|448)['\"]|name\s*:\s*['\"]X25519['\"]", JS),
    Rule("java-eddsa", "EdDSA", r'\.getInstance\s*\(\s*"(?:Ed25519|Ed448|EdDSA)"', JAVA),
    Rule("java-x25519", "X25519", r'\.getInstance\s*\(\s*"(?:X25519|X448|XDH)"', JAVA),
    Rule("go-eddsa", "EdDSA", r"\bed25519\.(?:GenerateKey|Sign|NewKeyFromSeed)\s*\(", GO),
    Rule("go-x25519", "X25519", r"\becdh\.X25519\s*\(|\btls\.X25519\b|\bcurve25519\.(?:X25519|ScalarMult|ScalarBaseMult)\s*\(", GO),
    Rule("rs-eddsa", "EdDSA", r"\bed25519_dalek\b", RS),
    Rule("rs-x25519", "X25519", r"\bx25519_dalek\b|\bagreement::X25519\b", RS),
    Rule("tf-eddsa", "EdDSA", r'\balgorithm\s*=\s*"ED25519"', TF),
    Rule("ssh-eddsa", "EdDSA", _SSH_START + r"ssh-ed(?:25519|448)" + _SSH_END),
    Rule("ssh-kex-x25519", "X25519", r"\bcurve25519-sha256(?:@libssh\.org)?\b"),
    Rule("tls-x25519", "X25519", _TLS_CURVE_KEYS + r".*\bX(?:25519|448)\b", CONF),

    # Finite-field Diffie-Hellman and DSA
    Rule("py-dh", "DH", r"\bdh\.generate_parameters\s*\(", PY),
    Rule("py-dsa", "DSA", r"\bdsa\.generate_private_key\s*\(|\bDSA\.generate\s*\(", PY),
    Rule("js-dh", "DH", r"\bcreateDiffieHellman(?:Group)?\s*\(", JS),
    Rule("java-dh", "DH", r'\b(?:KeyPairGenerator|KeyAgreement)\.getInstance\s*\(\s*"(?:DH|DiffieHellman)"', JAVA),
    Rule("java-dsa", "DSA", r'\bKeyPairGenerator\.getInstance\s*\(\s*"DSA"|"\w*withDSA"', JAVA),
    Rule("c-dh", "DH", r"\b(?:DH_generate_key|DH_new|EVP_PKEY_DH)\b", C),
    Rule("c-dsa", "DSA", r"\b(?:DSA_generate_key|EVP_PKEY_DSA)\b", C),
    Rule("ssh-kex-dh", "DH", r"\bdiffie-hellman-group[\w-]*"),
    Rule("ssh-dss", "DSA", _SSH_START + r"ssh-dss" + _SSH_END),
    Rule("tls-ciphers-dhe", "DH", _TLS_CIPHER_KEYS + r".*(?<![A-Z])DHE-", CONF),

    # Broken today, with or without a quantum computer
    Rule("md5", "MD5", r"\bhashlib\.md5\s*\(|createHash\s*\(\s*['\"]md5['\"]|MessageDigest\.getInstance\s*\(\s*\"MD5\""
                       r"|\bmd5\.(?:New|Sum)\s*\(|\bMD5\.(?:Create|new)\s*\(|\bEVP_md5\s*\(|\bDigest::MD5\b", CODE),
    Rule("php-md5", "MD5", r"(?<![\w>:$.])md5\s*\(", PHP),
    Rule("sha1", "SHA-1", r"\bhashlib\.sha1\s*\(|createHash\s*\(\s*['\"]sha1['\"]|MessageDigest\.getInstance\s*\(\s*\"SHA-?1\""
                          r"|\bsha1\.(?:New|Sum)\s*\(|\bSHA1\.(?:Create|new)\s*\(|\bEVP_sha1\s*\(|\bDigest::SHA1\b", CODE),
    Rule("php-sha1", "SHA-1", r"(?<![\w>:$.])sha1\s*\(", PHP),
    Rule("des", "DES", r"\bDES\.(?:new|Create)\s*\(|Cipher\.getInstance\s*\(\s*\"DES[/\"]|\bdes\.NewCipher\s*\("
                       r"|\bEVP_des_(?:ecb|cbc|cfb\w*|ofb)\b|['\"]des-(?:ecb|cbc)['\"]", CODE),
    Rule("3des", "3DES", r"\bDES3\.new\s*\(|Cipher\.getInstance\s*\(\s*\"DESede|\bdes\.NewTripleDESCipher\s*\("
                         r"|\bTripleDES\.Create\s*\(|\bEVP_des_ede\w*|['\"]des-ede3(?:-cbc)?['\"]", CODE),
    Rule("rc4", "RC4", r"\bARC4\.new\s*\(|Cipher\.getInstance\s*\(\s*\"(?:RC4|ARCFOUR)\"|\brc4\.NewCipher\s*\("
                       r"|\bEVP_rc4\s*\(|['\"]rc4['\"]", CODE),

    # Already quantum-safe: NIST post-quantum standards, hybrids and libraries
    Rule("pqc-hybrid", "Hybrid post-quantum key exchange",
         r"(?i)\b(?:X25519MLKEM768|SecP256r1MLKEM768|SecP384r1MLKEM1024|X25519Kyber768(?:Draft00)?"
         r"|sntrup761x25519-sha512(?:@openssh\.com)?|mlkem768x25519-sha256|mlkem768nistp256-sha256"
         r"|mlkem1024nistp384-sha384)\b"),
    Rule("pqc-mlkem", "ML-KEM", r"(?i)\b(?:ML[-_]?KEM(?:[-_]?(?:512|768|1024))?|Kyber(?:512|768|1024)?)\b"),
    Rule("pqc-mldsa", "ML-DSA", r"(?i)\b(?:ML[-_]?DSA(?:[-_]?(?:44|65|87))?|Dilithium[235]?)\b"),
    Rule("pqc-slhdsa", "SLH-DSA", r"(?i)\b(?:SLH[-_]?DSA[\w-]*|SPHINCS\+?)"),
    Rule("pqc-fndsa", "FN-DSA", r"(?i)\b(?:FN[-_]?DSA(?:[-_]?(?:512|1024))?|Falcon-?(?:512|1024))\b"),
    Rule("pqc-library", "Post-quantum library", r"(?i)\b(?:liboqs|oqs-?provider|open-quantum-safe|pqclean)\b"),
]

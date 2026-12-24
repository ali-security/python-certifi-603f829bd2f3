import os
import ssl
import unittest

import certifi


def _trusted_common_names() -> set:
    # Load the bundle the way TLS clients do and collect the subject common
    # names of every root CA it makes a trust anchor.
    context = ssl.create_default_context(cafile=certifi.where())
    names = set()
    for cert in context.get_ca_certs():
        for rdn in cert.get("subject", ()):
            for key, value in rdn:
                if key == "commonName":
                    names.add(value)
    return names


class TestCertifi(unittest.TestCase):
    def test_cabundle_exists(self) -> None:
        assert os.path.exists(certifi.where())

    def test_read_contents(self) -> None:
        content = certifi.contents()
        assert "-----BEGIN CERTIFICATE-----" in content

    def test_py_typed_exists(self) -> None:
        assert os.path.exists(
            os.path.join(os.path.dirname(certifi.__file__), 'py.typed')
        )

    def test_hongkong_post_root_ca_1_removed(self) -> None:
        # CVE-2023-37920: the expired Hongkong Post Root CA 1 must not be trusted.
        content = certifi.contents()
        assert '# Label: "Hongkong Post Root CA 1"' not in content
        assert (
            "f9:e6:7d:33:6c:51:00:2a:c0:54:c6:32:02:2d:66:dd:"
            "a2:e7:e3:ff:f1:0a:d0:61:ed:31:d8:bb:b4:10:cf:b2"
        ) not in content
        assert (
            "MIIDMDCCAhigAwIBAgICA+gwDQYJKoZIhvcNAQEFBQAwRzELMAkGA1UEBhMCSEsx"
        ) not in content
        names = _trusted_common_names()
        assert "Hongkong Post Root CA 1" not in names
        assert "Hongkong Post Root CA 3" in names

    def test_e_tugra_roots_removed(self) -> None:
        # CVE-2023-37920: the distrusted e-Tugra root certificates must not be
        # trusted.
        content = certifi.contents()
        removed = {
            "E-Tugra Certification Authority": (
                "b0:bf:d5:2b:b0:d7:d9:bd:92:bf:5d:4d:c1:3d:a2:55:"
                "c0:2c:54:2f:37:83:65:ea:89:39:11:f5:5e:55:f2:3c"
            ),
            "E-Tugra Global Root CA RSA v3": (
                "ef:66:b0:b1:0a:3c:db:9f:2e:36:48:c7:6b:d2:af:18:"
                "ea:d2:bf:e6:f1:17:65:5e:28:c4:06:0d:a1:a3:f4:c2"
            ),
            "E-Tugra Global Root CA ECC v3": (
                "87:3f:46:85:fa:7f:56:36:25:25:2e:6d:36:bc:d7:f1:"
                "6f:c2:49:51:f2:64:e4:7e:1b:95:4f:49:08:cd:ca:13"
            ),
        }
        names = _trusted_common_names()
        for label, sha256 in removed.items():
            assert '# Label: "%s"' % label not in content
            assert sha256 not in content
            assert label not in names
        assert "E-Tu" not in content

    def test_globaltrust_2020_removed(self) -> None:
        # CVE-2024-39689: the distrusted GLOBALTRUST 2020 root must not be
        # trusted.
        content = certifi.contents()
        assert '# Label: "GLOBALTRUST 2020"' not in content
        assert (
            "9a:29:6a:51:82:d1:d4:51:a2:e3:7f:43:9b:74:da:af:"
            "a2:67:52:33:29:f9:0f:9a:0d:20:07:c3:34:e2:3c:9a"
        ) not in content
        assert (
            "MIIFgjCCA2qgAwIBAgILWku9WvtPilv6ZeUwDQYJKoZIhvcNAQELBQAwTTELMAkG"
        ) not in content
        names = _trusted_common_names()
        assert "GLOBALTRUST 2020" not in names
        assert "ANF Secure Server Root CA" in names

    def test_emsign_ecc_root_ca_g3_removed(self) -> None:
        # CVE-2026-144304: the distrusted emSign ECC Root CA - G3 must not be
        # trusted, while the remaining emSign roots stay in the bundle.
        content = certifi.contents()
        assert '# Label: "emSign ECC Root CA - G3"' not in content
        assert (
            "86:a1:ec:ba:08:9c:4a:8d:3b:be:27:34:c6:12:ba:34:"
            "1d:81:3e:04:3c:f9:e8:a8:62:cd:5c:57:a3:6b:be:6b"
        ) not in content
        assert (
            "MIICTjCCAdOgAwIBAgIKPPYHqWhwDtqLhDAKBggqhkjOPQQDAzBrMQswCQYDVQQG"
        ) not in content
        names = _trusted_common_names()
        assert "emSign ECC Root CA - G3" not in names
        for label in (
            "emSign Root CA - G1",
            "emSign Root CA - C1",
            "emSign ECC Root CA - C3",
        ):
            assert '# Label: "%s"' % label in content
            assert label in names

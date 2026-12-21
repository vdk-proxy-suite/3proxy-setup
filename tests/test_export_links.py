import copy
import os
from pathlib import Path
import socket
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import addressing
import export_links
import migrate_v2


class ExportTests(unittest.TestCase):
    def test_private_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            for ext in (".csv", ".txt", ".json", ".md"):
                path = Path(tmp) / ("result" + ext)
                export_links.write_private([dict(url="private", port=1234)], path)
                self.assertEqual("private" in path.read_text(), ext != ".md")
                if os.name == "posix":
                    self.assertEqual(path.stat().st_mode & 0o777, 0o600)
                with self.assertRaises(FileExistsError):
                    export_links.write_private([dict(url="changed")], path)
            with self.assertRaises(ValueError):
                export_links.write_private([dict(url="private")], ROOT / "never.txt")

    def profile(self):
        return export_links.config.load_config(ROOT / "config.example.yaml")

    def test_split_binds_no_duplicate_links(self):
        data = self.profile()
        first = data["listeners"][0]
        first.update(bind=["192.0.2.1"], accept_families=["ipv4"], endpoints=["dual", "v4"])
        data["listeners"].append(dict(first, id="socks_v6", bind=["2001:db8::1"],
                                      accept_families=["ipv6"], endpoints=["dual", "v6"]))
        rows = export_links.catalogue(data)
        self.assertEqual(len(rows), 9)
        self.assertEqual(rows[0]["families"], "ipv4,ipv6")
        self.assertEqual(len(export_links.catalogue(data, family="ipv6")), 6)
        self.assertNotIn("@", rows[0]["url"])
        data["listeners"].pop()
        with self.assertRaisesRegex(ValueError, "missing listener family"):
            export_links.catalogue(data)

    def test_validate_cert_and_alias(self):
        for bad in (["dual", "dual"], ["missing"], []):
            data = self.profile()
            data["listeners"][0]["endpoints"] = bad
            with self.assertRaises(ValueError):
                export_links.catalogue(data)
        data = self.profile()
        data["tls"]["certificates"]["public-dns"]["identifiers"].pop()
        with self.assertRaisesRegex(ValueError, "certificate identifiers"):
            export_links.catalogue(data)

    def test_wrong_family(self):
        with patch.object(socket, "getaddrinfo", return_value=[(socket.AF_INET6,)]):
            with self.assertRaises(ValueError):
                addressing.check_dns_families("proxy.example.org", 443, ["ipv4"])

    def test_escape(self):
        data = self.profile()
        data["local_auth"] = dict(username="example", password="unit@/")
        row = export_links.catalogue(data, include_auth=True)[0]
        self.assertIn("unit%40%2F@", row["url"])

    def test_migration(self):
        source = migrate_v2.config.load_config(ROOT / "config.example.yaml")
        original = copy.deepcopy(source)
        names = ["dual.example.org", "v4.example.org", "v6.example.org"]
        with self.assertRaises(ValueError):
            migrate_v2.migrate(source, names[:1] * 3)
        result = migrate_v2.migrate(source, names)
        self.assertEqual(source, original)
        self.assertEqual(result["schema_version"], 2)
        self.assertEqual(list(result["endpoints"]), ["dual", "v4", "v6"])
        for key in ("local_auth", "access"):
            self.assertEqual(result[key], original[key])
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "new.yaml"
            migrate_v2.save(result, path)
            with self.assertRaises(FileExistsError):
                migrate_v2.save({}, path)
            self.assertEqual(migrate_v2.yaml.safe_load(path.read_text()), result)

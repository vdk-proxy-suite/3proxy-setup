#!/usr/bin/env python3
"""Offline conversion for named instances. No service changes, no overwrites."""
import argparse
import copy
import ipaddress
import os
from pathlib import Path

import yaml
import config


def catalog(names):
    if not names or len(set(names)) != 3:
        raise ValueError("specify three distinct DNS names")
    return {key: dict(host=host, families=families)
            for key, host, families in zip(("dual", "v4", "v6"), names,
                                           (["ipv4", "ipv6"], ["ipv4"], ["ipv6"]))}


def save(data, path):
    if Path(__file__).resolve().parents[1] in path.resolve().parents:
        raise ValueError("choose a private output outside the installer")
    content = yaml.safe_dump(data, sort_keys=False)
    with os.fdopen(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "w", encoding="utf-8") as f:
        f.write(content)


def migrate(source, names=None):
    data = copy.deepcopy(source)
    if not data.get("instance", {}).get("id") or data.get("schema_version", 2) != 2:
        raise ValueError("expected named legacy or v2 profile")
    data["install"].update(version=config.INSTALL_VERSION, source_url=config.INSTALL_SOURCE_URL,
                           sha256=config.INSTALL_SHA256)
    server = data["server"]
    if "schema_version" not in data:
        config.validate(data)
        data["schema_version"] = 2
        public = server.pop("public_ip")
        default = server.pop("listen_ip")
        server["udp_public_ip"] = public
        expected = {"direct": public}
        for key, parent in data.get("upstreams", {}).items():
            expected[key] = parent.pop("expected_egress_ip")
        tls = data.get("tls", {})
        cert = tls.pop("server", None)
        if cert:
            if cert.get("mode", "managed") != "managed":
                raise ValueError("review legacy external or IP ACME before migration")
            cert["mode"] = "managed"
            ids = cert.pop("dns_names")
            if not names and "localhost" not in ids:
                raise ValueError("local TLS needs localhost")
            cert["identifiers"] = list(names or ["localhost"])
            tls["certificates"] = {"managed": cert}
        egress = data["probes"]["egress"] = {}
        for item in data["listeners"]:
            bind = item.pop("listen_ip", default)
            addr = ipaddress.ip_address(bind)
            families = ["ipv4", "ipv6"] if bind == "::" else ["ipv" + str(addr.version)]
            item.update(bind=[bind], accept_families=families, outbound={"family": "ipv4"})
            if addr.is_loopback:
                if names:
                    raise ValueError("never publish a loopback listener")
                item["endpoint"] = dict(host="localhost" if item["protocol"] == "https" else bind,
                                        families=families)
            elif not names:
                raise ValueError("DNS names required for non-loopback migration")
            if item["protocol"] == "https":
                item["tls_certificate"] = "managed"
            route = item["parent"]
            egress[route] = {"ipv4": {"expected_ips": [expected[route]]}}
    if names:
        data["endpoints"] = catalog(names)
        for item in data["listeners"]:
            if any(ipaddress.ip_address(b).is_loopback for b in item["bind"]):
                raise ValueError("loopback bind in public profile")
            item.pop("endpoint", None)
            item["endpoints"] = [k for k, e in data["endpoints"].items()
                                 if set(e["families"]) & set(item["accept_families"])]
        certs = data.get("tls", {}).get("certificates", {})
        if len(certs) > 1:
            raise ValueError("review multiple certificates manually")
        for cert in certs.values():
            if cert["mode"] == "external":
                raise ValueError("review external SANs before migration")
            cert["identifiers"] = list(names)
            if cert["mode"] == "acme":
                cert["acme"]["profile"] = "auto"
    config.validate(data)
    return data


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--dns", nargs=3, metavar=("DUAL", "V4", "V6"))
    args = parser.parse_args()
    try:
        save(migrate(config.load_config(args.config), args.dns), args.output)
    except Exception:
        parser.error("migration failed; check named instance, DNS families, TLS mode and output path")


if __name__ == "__main__":
    main()

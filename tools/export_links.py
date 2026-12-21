#!/usr/bin/env python3
"""Private, exclusive file export. Never send credentials to stdout."""
import argparse
import csv
import json
import os
from pathlib import Path
import tempfile
import ipaddress
from urllib.parse import quote

import addressing
import config
import schema_v2 as schema


def write_private(rows, path):
    if not rows:
        raise ValueError("no matching links")
    root = Path(__file__).resolve().parents[1]
    if root in path.resolve().parents:
        raise ValueError("use a private directory outside the installer")
    fmt = path.suffix.lower()
    if fmt not in (".json", ".txt", ".csv", ".md"):
        raise ValueError("choose a supported extension")
    with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, encoding="utf-8",
                                     newline="", delete=False) as out:
        try:
            if fmt == ".json":
                json.dump(rows, out, indent=2)
            elif fmt == ".csv":
                writer = csv.DictWriter(out, fieldnames=list(rows[0]))
                writer.writeheader()
                for row in rows:
                    writer.writerow({k: ("'" + str(v) if str(v).startswith(("=", "+", "-", "@")) else v)
                                     for k, v in row.items()})
            elif fmt == ".md":
                for row in rows:
                    print("- " + " · ".join(f"{k} `{v}`" for k, v in row.items()
                                            if k not in ("url", "https_url")), file=out)
            else:
                for row in rows:
                    print(row["url"], file=out)
            out.close()
            if os.name == "nt":
                os.rename(out.name, path)  # Windows refuses existing destinations.
            else:
                os.link(out.name, path)
        finally:
            out.close()
            Path(out.name).unlink(missing_ok=True)


def catalogue(data, protocol=None, parent=None, family=None, user=None, include_auth=False):
    if not schema.enabled(data):
        raise ValueError("migrate to schema_version 2 before export")
    config.validate(data)
    auth = data.get("local_auth", {})
    rows = {}
    for listener in data["listeners"]:
        proto, route = listener["protocol"], listener["parent"]
        if (protocol and protocol != proto) or (parent and parent != route):
            continue
        strong = config.effective_listener_access(data, listener).get("mode", "strong") == "strong"
        if user and (not strong or auth.get("username") != user):
            continue
        login = ""
        if include_auth and strong:
            fields = (auth["username"], auth["password"])
            if any(v.startswith(("CHANGE_ME", "GENERATE")) for v in fields):
                raise ValueError("unresolved credentials")
            login = ":".join(quote(v, safe="") for v in fields) + "@"
        for variant in schema.variants(data, listener):
            ep = schema.endpoint(data, variant)
            host, families = ep["host"], ep["families"]
            binds = listener["bind"]
            if all(ipaddress.ip_address(b).is_loopback for b in binds):
                host = binds[0]
                families = [addressing.identity(host).family]
                if proto == "https":
                    wanted = schema.certificate_identities(data, variant["tls_certificate"])
                    if any(i.value == "localhost" for i in wanted):
                        host = "localhost"
                    elif addressing.identity(host) not in wanted:
                        raise ValueError("loopback TLS name not covered")
            address = addressing.authority(host, listener["port"])
            key = (proto, address)
            if key not in rows:
                rows[key] = dict(protocol=proto, parent=route, address=address, families="",
                                 auth="strong" if strong else "iponly", url=f"{proto}://{login}{address}")
            row = rows[key]
            if row["parent"] != route or row["url"] != f"{proto}://{login}{address}":
                raise ValueError("ambiguous endpoint")
            row["families"] = ",".join(sorted(set(row["families"].split(",") + families) - {""}))
    return [r for r in rows.values() if not family or family in r["families"].split(",")]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--protocol", choices=["http", "https", "socks5"])
    parser.add_argument("--parent")
    parser.add_argument("--family", choices=["ipv4", "ipv6"])
    parser.add_argument("--user")
    parser.add_argument("--include-auth", action="store_true")
    args = parser.parse_args()
    try:
        rows = catalogue(config.load_config(args.config), args.protocol, args.parent,
                         args.family, args.user, args.include_auth)
        write_private(rows, args.output)
        print(f"Exported {len(rows)} entries")
    except Exception:
        parser.error("check config, filters and private output path (must not exist)")


if __name__ == "__main__":
    main()

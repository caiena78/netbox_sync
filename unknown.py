#!/usr/bin/env python3
"""
unknown.py
==========
Move every device in the NetBox site with slug ``unknown`` to the site that
owns the subnet of its primary IP (primary_ip4 -> primary_ip6 -> oob_ip).

The most specific prefix that has a site wins.  Devices with no IP, no
matching prefix, or tied prefixes at different sites are left alone and
reported.  Only ``device.site`` is changed (rack/location/position are
cleared when set, since NetBox rejects them at a different site).

Use --dry-run to see what would move.
"""

from __future__ import annotations

import argparse
import logging
import os
import sys
from typing import List, Optional, Tuple

from netbox_client import NetBoxClient, NetBoxClientError
from sync_netbox_interfaces import _configure_logging
from vault_client import (
    VaultClient,
    VaultError,
    add_vault_parser_args,
    is_vault_configured,
    resolve_vault_auth,
)

UNKNOWN_SLUG = "unknown"

log = logging.getLogger("unknown")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Move devices from the 'unknown' NetBox site to the site "
                    "that owns their primary IP's subnet.",
    )
    nb = p.add_argument_group("NetBox connection")
    nb.add_argument("--netbox-url", default=os.environ.get("NETBOX_URL", ""),
                    metavar="URL", help="NetBox base URL (env: NETBOX_URL). Ignored when Vault is configured.")
    nb.add_argument("--netbox-token", default=os.environ.get("NETBOX_API", ""),
                    metavar="TOKEN", help="NetBox API token (env: NETBOX_API). Ignored when Vault is configured.")
    nb.add_argument("--netbox-verify-ssl", action=argparse.BooleanOptionalAction,
                    default=True, help="Verify NetBox TLS certificate (default: true)")
    run = p.add_argument_group("Runtime options")
    run.add_argument("--dry-run", action="store_true",
                     help="Report what would move without writing to NetBox")
    run.add_argument("--log-level", choices=["DEBUG", "INFO", "WARNING", "ERROR"], default="INFO")
    run.add_argument("--log-file", metavar="PATH", default=None,
                     help="Also write log output to this file (appended, UTF-8).")
    add_vault_parser_args(p.add_argument_group("Vault authentication"))
    return p


def pick_site(prefixes: List[Tuple[int, Optional[int]]], unknown_id: int) -> Tuple[Optional[int], str]:
    """
    Choose the target site from ``(mask_length, site_id)`` prefix tuples.

    Returns ``(site_id, "")`` to move, or ``(None, reason)`` to leave the device.
    """
    sited = [(m, s) for m, s in prefixes if s is not None]
    if not sited:
        return None, "no matching prefix with a site"
    best = max(m for m, _ in sited)
    sites = {s for m, s in sited if m == best}
    if len(sites) > 1:
        return None, f"ambiguous: /{best} prefixes at different sites {sorted(sites)}"
    site = sites.pop()
    if site == unknown_id:
        return None, "subnet is itself assigned to the unknown site"
    return site, ""


def main() -> None:
    args = build_parser().parse_args()
    _configure_logging(args.log_level, args.log_file)

    if is_vault_configured(args):
        addr, role_id, secret_id = resolve_vault_auth(args)
        vault = VaultClient(addr=addr, role_id=role_id, secret_id=secret_id,
                            mount=args.vault_mount, path=args.vault_path)
        try:
            secrets = vault.get_secrets()
        except VaultError as exc:
            log.error("Failed to load credentials from Vault: %s", exc)
            sys.exit(1)
        netbox_url, netbox_token = secrets["netbox_url"], secrets["netbox_token"]
    else:
        if not (args.netbox_url and args.netbox_token):
            log.error("Missing required credentials: --netbox-url / NETBOX_URL and --netbox-token / NETBOX_API")
            sys.exit(1)
        netbox_url, netbox_token = args.netbox_url, args.netbox_token

    nb = NetBoxClient(base_url=netbox_url, token=netbox_token,
                      verify_ssl=args.netbox_verify_ssl)

    site = nb.nb.dcim.sites.get(slug=UNKNOWN_SLUG)
    if site is None:
        log.error("No NetBox site with slug %r", UNKNOWN_SLUG)
        sys.exit(1)
    unknown_id = site.id

    devices = nb.get_devices({"site_id": unknown_id})
    log.info("%d device(s) in site %r%s", len(devices), UNKNOWN_SLUG,
             "  [DRY-RUN]" if args.dry_run else "")

    moved = skipped = failed = 0
    for dev in devices:
        name = dev["name"]
        ip = nb.get_device_mgmt_ip(dev)
        if not ip:
            log.warning("%-30s  skipped: no primary/oob IP", name)
            skipped += 1
            continue
        try:
            prefixes = nb.get_prefixes_containing_ip(ip)
            target, reason = pick_site(
                [(int(p["prefix"].split("/")[1]), nb._extract_site_id_from_prefix(p))
                 for p in prefixes],
                unknown_id,
            )
            if target is None:
                log.warning("%-30s  skipped (%s): %s", name, ip, reason)
                skipped += 1
                continue
            payload = {"site": target}
            # NetBox rejects a rack/location from another site.
            payload.update({k: None for k in ("rack", "location", "position") if dev.get(k) is not None})
            if args.dry_run:
                log.info("DRY-RUN  %-30s  would move to site id=%s (%s)", name, target, ip)
            else:
                nb.update_device(dev["id"], payload)
                log.info("%-30s  moved to site id=%s (%s)", name, target, ip)
            moved += 1
        except NetBoxClientError as exc:
            log.error("%-30s  failed: %s", name, exc)
            failed += 1

    log.info("DONE  moved=%d skipped=%d failed=%d%s", moved, skipped, failed,
             "  [DRY-RUN]" if args.dry_run else "")


if __name__ == "__main__":
    main()

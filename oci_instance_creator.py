#!/usr/bin/env python3
"""OCI Free Tier instance creator (Krutik Tech method, safety-adapted).

Based on the user-supplied oci_instance_creator.py: retry launch every
180 seconds, rotate availability domains, log every response, optional
Telegram alert on success.

Safety adaptations for running in a public GitHub Actions repo:
- Reuses existing repo secrets (OCI_PRIVATE_KEY contents, SSH_PUBLIC_KEY).
- Auto-discovers compartment (tenancy root), public subnet, latest
  Ubuntu 24.04 ARM image and availability domains.
- Refuses to launch if any A1 instance already exists (duplicate guard).
- Tries 2 OCPU/12 GB first, then 1 OCPU/6 GB (SHAPE_CONFIGS).
- 429 responses back off 3x the retry interval.
- Never prints OCIDs, IPs, fingerprints or keys to the log; the public
  IP is sent only via Telegram when a bot token/chat id are configured.
- Bounded run time (RUN_MINUTES) so scheduled runs hand over cleanly.
"""

from __future__ import annotations

import json
import os
import re
import sys
import time
from datetime import datetime, timezone

import oci
import requests

CAPACITY_CODES = {429, 500, 502, 503, 504}
FATAL_CODES = {400, 401, 403, 404}
SENSITIVE_RE = re.compile(
    r"(ocid1\.[A-Za-z0-9_.\-]+|\b\d{1,3}(?:\.\d{1,3}){3}\b|"
    r"[0-9a-f]{2}(?::[0-9a-f]{2}){10,})",
    re.IGNORECASE,
)


def env(name: str, default: str = "") -> str:
    return os.getenv(name, default).strip()


def clean(text: object) -> str:
    return SENSITIVE_RE.sub("[hidden]", str(text))


def log(message: str) -> None:
    stamp = datetime.now(timezone.utc).strftime("%H:%M:%S")
    print(f"[{stamp}] {clean(message)}", flush=True)


def build_config() -> dict:
    private_key = os.getenv("OCI_PRIVATE_KEY", "")
    key_file = env("OCI_KEY_FILE")
    cfg = {
        "user": env("OCI_USER_OCID"),
        "fingerprint": env("OCI_FINGERPRINT"),
        "tenancy": env("OCI_TENANCY_OCID"),
        "region": env("OCI_REGION", "ca-montreal-1"),
    }
    if private_key.strip():
        cfg["key_content"] = private_key
    elif key_file:
        cfg["key_file"] = os.path.expanduser(key_file)
    missing = [k for k in ("user", "fingerprint", "tenancy", "region") if not cfg[k]]
    if not (cfg.get("key_content") or cfg.get("key_file")):
        missing.append("OCI_PRIVATE_KEY/OCI_KEY_FILE")
    if missing:
        raise SystemExit(f"Missing OCI configuration: {', '.join(missing)}")
    oci.config.validate_config(cfg)
    return cfg


def parse_sizes(raw: str) -> list[tuple[float, float]]:
    sizes = []
    for part in raw.split(","):
        part = part.strip()
        if not part:
            continue
        ocpus, _, mem = part.partition(":")
        sizes.append((float(ocpus), float(mem)))
    return sizes or [(2.0, 12.0), (1.0, 6.0)]


def mark_done() -> None:
    output = os.getenv("GITHUB_OUTPUT")
    if output:
        with open(output, "a", encoding="utf-8") as fh:
            fh.write("done=true\n")


def telegram(text: str) -> None:
    token, chat_id = env("TELEGRAM_BOT_TOKEN"), env("TELEGRAM_CHAT_ID")
    if not token or not chat_id:
        return
    try:
        requests.post(
            f"https://api.telegram.org/bot{token}/sendMessage",
            json={"chat_id": chat_id, "text": text[:4000]},
            timeout=15,
        )
    except requests.RequestException as exc:
        log(f"Telegram notification failed: {type(exc).__name__}")


def existing_a1(compute, compartment: str, display_name: str):
    instances = compute.list_instances(compartment_id=compartment).data
    for inst in instances:
        if inst.lifecycle_state in {"TERMINATED", "TERMINATING"}:
            continue
        if inst.display_name == display_name or (
            inst.shape or ""
        ).startswith("VM.Standard.A1"):
            return inst
    return None


def discover(cfg: dict, compartment: str):
    identity = oci.identity.IdentityClient(cfg)
    compute = oci.core.ComputeClient(cfg)
    vnet = oci.core.VirtualNetworkClient(cfg)

    ads = [
        ad.name
        for ad in identity.list_availability_domains(compartment).data
        if ad.name
    ]
    if not ads:
        raise SystemExit("No availability domains found.")

    subnet_id = env("OCI_SUBNET_OCID")
    if not subnet_id:
        for subnet in vnet.list_subnets(compartment).data:
            if not subnet.prohibit_public_ip_on_vnic:
                subnet_id = subnet.id
                break
    if not subnet_id:
        raise SystemExit("No public subnet found; create a VCN with internet access.")

    image_id = env("OCI_IMAGE_OCID")
    if not image_id:
        images = compute.list_images(
            compartment,
            shape="VM.Standard.A1.Flex",
            operating_system="Canonical Ubuntu",
            operating_system_version="24.04",
            sort_by="TIMECREATED",
            sort_order="DESC",
        ).data
        arm = [i for i in images if "aarch64" in (i.display_name or "")]
        if not arm:
            raise SystemExit("No Ubuntu 24.04 ARM image found.")
        image_id = arm[0].id
        log(f"Using image: {arm[0].display_name}")
    return compute, vnet, ads, subnet_id, image_id


def public_ip(compute, vnet, compartment: str, instance_id: str) -> str | None:
    deadline = time.monotonic() + 180
    while time.monotonic() < deadline:
        try:
            for att in compute.list_vnic_attachments(
                compartment_id=compartment, instance_id=instance_id
            ).data:
                if att.lifecycle_state == "ATTACHED" and att.vnic_id:
                    ip = vnet.get_vnic(att.vnic_id).data.public_ip
                    if ip:
                        return ip
        except Exception:
            pass
        time.sleep(5)
    return None


def main() -> int:
    cfg = build_config()
    compartment = env("OCI_COMPARTMENT_OCID") or cfg["tenancy"]
    display_name = env("DISPLAY_NAME", "hermes-agent-large")
    shape = env("SHAPE", "VM.Standard.A1.Flex")
    sizes = parse_sizes(env("SHAPE_CONFIGS", "2:12,1:6"))
    boot_gb = int(env("BOOT_VOLUME_GB", "50"))
    interval = max(30, int(env("RETRY_INTERVAL_SECONDS", "180")))
    run_minutes = float(env("RUN_MINUTES", "25"))
    ssh_key = env("SSH_PUBLIC_KEY") or env("OCI_SSH_PUBLIC_KEY")
    if not ssh_key:
        raise SystemExit("Missing SSH_PUBLIC_KEY.")

    compute, vnet, ads, subnet_id, image_id = discover(cfg, compartment)
    log(
        f"Region {cfg['region']} | {shape} | sizes "
        + ", ".join(f"{o:g} OCPU/{m:g} GB" for o, m in sizes)
        + f" | ADs: {len(ads)} | retry every {interval}s"
    )

    found = existing_a1(compute, compartment, display_name)
    if found is not None:
        log(
            f"Instance already exists ({found.display_name}, "
            f"{found.lifecycle_state}); not creating another."
        )
        mark_done()
        return 0

    deadline = time.monotonic() + run_minutes * 60
    attempt = 0
    while True:
        attempt += 1
        ocpus, memory = sizes[(attempt - 1) % len(sizes)]
        ad = ads[(attempt - 1) % len(ads)]
        details = oci.core.models.LaunchInstanceDetails(
            availability_domain=ad,
            compartment_id=compartment,
            display_name=display_name,
            shape=shape,
            shape_config=oci.core.models.LaunchInstanceShapeConfigDetails(
                ocpus=ocpus, memory_in_gbs=memory
            ),
            create_vnic_details=oci.core.models.CreateVnicDetails(
                subnet_id=subnet_id, assign_public_ip=True
            ),
            source_details=oci.core.models.InstanceSourceViaImageDetails(
                source_type="image",
                image_id=image_id,
                boot_volume_size_in_gbs=boot_gb,
            ),
            metadata={"ssh_authorized_keys": ssh_key},
        )
        wait = interval
        try:
            inst = compute.launch_instance(details).data
            log(f"#{attempt} {ocpus:g}/{memory:g}: instance created, provisioning.")
            ip = public_ip(compute, vnet, compartment, inst.id)
            telegram(
                "SUCCESS: Oracle big free machine created.\n"
                f"Name: {display_name}\nSize: {ocpus:g} OCPU / {memory:g} GB\n"
                f"Public IP: {ip or 'pending'}"
            )
            log("Success. Stopping; details sent by Telegram if configured.")
            mark_done()
            return 0
        except oci.exceptions.ServiceError as err:
            msg = (err.message or "").lower()
            record = {
                "attempt": attempt,
                "size": f"{ocpus:g}:{memory:g}",
                "status": err.status,
                "code": err.code,
                "message": clean(err.message or ""),
            }
            print(json.dumps(record), flush=True)
            if "out of host capacity" in msg or "out of capacity" in msg:
                log(f"#{attempt} {ocpus:g}/{memory:g}: out of capacity")
            elif err.status == 429:
                wait = interval * 3
                log(f"#{attempt}: rate limited (429), backing off {wait}s")
            elif err.status in FATAL_CODES:
                log(f"#{attempt}: fatal error {err.status} {err.code}; stopping.")
                telegram(f"OCI bot stopped on fatal error {err.status} {err.code}.")
                return 1
            elif err.status in CAPACITY_CODES:
                log(f"#{attempt} {ocpus:g}/{memory:g}: retryable {err.status}")
            else:
                log(f"#{attempt}: unexpected error {err.status} {err.code}; stopping.")
                return 1
        except Exception as exc:  # network/client hiccup: retry within budget
            log(f"#{attempt}: client error {type(exc).__name__}; will retry.")

        if time.monotonic() + wait > deadline:
            log("Run budget finished; next scheduled run continues the hunt.")
            return 0
        time.sleep(wait)


if __name__ == "__main__":
    sys.exit(main())

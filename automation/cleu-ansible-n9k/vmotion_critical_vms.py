#!/usr/bin/env python

import argparse
import sys
import subprocess
import os
import json
import CLEUCreds  # type: ignore

CRITICAL_VMS_DC1 = [
    "DC1-AD",
    "CL-VCENTER",
    "DC1-UMBRELLA",
    "DC1-DNS",
    "DC1-DHCP",
    "DC1-ISE",
]

CRITICAL_VMS_DC2 = [
    "DC2-AD",
    "CL-VCENTER",
    "DC2-UMBRELLA",
    "DC2-DNS",
    "DC2-DHCP",
    "DC2-ISE",
]


def main():
    parser = argparse.ArgumentParser(prog=sys.argv[0], description="vMotion critical VMs to a given host")
    parser.add_argument(
        "--host",
        "-H",
        metavar="<HOST>",
        required=True,
        help="vSphere host to which to migrate VMs",
    )
    args = parser.parse_args()

    if "dc1-" not in args.host.lower() and "dc2-" not in args.host.lower():
        if "dc1-" not in args.host.lower():
            print("WARNING: The target host SHOULD be in DC1 and must be specified by hostname; use DC2 if you know what you're doing.")
    else:
        print("ERROR: The target host must be in either DC1 or DC2 and must be specified by hostname.")
        exit(1)

    os.environ["VMWARE_USER"] = CLEUCreds.VMWARE_USER
    os.environ["VMWARE_PASSWORD"] = CLEUCreds.VMWARE_PASSWORD

    os.environ["ANSIBLE_FORCE_COLOR"] = "True"
    os.environ["ANSIBLE_HOST_KEY_CHECKING"] = "False"
    os.environ["ANSIBLE_PERSISTENT_COMMAND_TIMEOUT"] = "300"

    command = [
        "ansible-playbook",
        "-i",
        "inventory/hosts",
        "-e",
        f"vmware_host={args.host}",
        "-e",
        f'{{"vms": {json.dumps(CRITICAL_VMS_DC1 if "dc1-" in args.host.lower() else CRITICAL_VMS_DC2)}}}',
        "-e",
        "ansible_python_interpreter={}".format(sys.executable),
        "--tags",
        "vmotion",
        "vmotion-vms-playbook.yml",
    ]

    p = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    output = ""
    for c in iter(lambda: p.stdout.read(1), b""):
        output += c.decode("utf-8")

    p.wait()
    rc = p.returncode

    if rc != 0:
        print(f"\n\n***ERROR: Failed to vMotion critical VMs\n{output}!")


if __name__ == "__main__":
    main()

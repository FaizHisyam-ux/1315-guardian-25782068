import csv
import os
import re
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime


import yaml
from netmiko import ConnectHandler


PLAYBOOK = "deploy_golden.yaml"
INVENTORY_FILE = "inventory.yaml"
POLICY_FILE = "desired_state.yaml"
MAX_WORKERS = 7


def load_policy(path=POLICY_FILE):
    with open(path, "r") as f:
        return yaml.safe_load(f)


def load_devices(path=INVENTORY_FILE):
    with open(path, "r") as f:
        inv = yaml.safe_load(f)

    all_vars = inv.get("all", {}).get("vars", {})
    children = inv.get("all", {}).get("children", {})
    devices = []

    for group_name, role in [("routers", "router"), ("switches", "switch")]:
        hosts = children.get(group_name, {}).get("hosts", {})
        for name, host_vars in hosts.items():
            host_vars = host_vars or {}
            devices.append({
                "name": name,
                "role": role,
                "netmiko": {
                    "device_type": "cisco_ios",
                    "host": host_vars.get("ansible_host"),
                    "username": host_vars.get("ansible_user", all_vars.get("ansible_user")),
                    "password": str(host_vars.get("ansible_password", all_vars.get("ansible_password"))),
                    "secret": str(host_vars.get("ansible_become_password", all_vars.get("ansible_become_password", ""))),
                    "timeout": 10,
                },
            })
    return devices


def check_hostname(conn, dev_name, policy):
    expected = f"{dev_name}-{policy['npm_xyz']}"
    actual_prompt = conn.find_prompt().strip().rstrip("#>")
    if actual_prompt == expected:
        return "GS-01", "hostname", expected, actual_prompt, "COMPLIANT"
    return "GS-01", "hostname", expected, f"renamed to {actual_prompt}", "DRIFT"


def check_syslog(conn, policy):
    expected = f"logging host {policy['syslog_server']}"
    out = conn.send_command("show running-config | include logging host")
    present = any(line.strip() == expected for line in out.splitlines())
    if present:
        return "GS-02", "syslog", expected, "present", "COMPLIANT"
    return "GS-02", "syslog", expected, "missing", "DRIFT"


def check_loopback(conn, policy):
    lb = policy["router_policy"]["loopback"]
    lb_name = lb["name"]
    expected = f"up + {lb['ip']} + {lb['description']}"

    run_out = conn.send_command(f"show running-config interface {lb_name}")
    if "Invalid input" in run_out or not run_out.strip():
        return "GS-03", lb_name, expected, "missing", "DRIFT"

    brief_out = conn.send_command(f"show ip interface brief | include {lb_name}")
    if "administratively down" in brief_out.lower() or re.search(r"^\s*shutdown\b", run_out, re.MULTILINE):
        return "GS-03", lb_name, expected, "shutdown", "DRIFT"

    desc_match = re.search(r"^\s*description\s+(.+)$", run_out, re.MULTILINE)
    actual_desc = desc_match.group(1).strip() if desc_match else "missing"
    if actual_desc != lb["description"]:
        return "GS-03", lb_name, expected, f"renamed to {actual_desc}", "DRIFT"
    ip_line = f"ip address {lb['ip']} {lb['mask']}"

    if not re.search(rf"^\s*{re.escape(ip_line)}\s*$", run_out, re.MULTILINE):
        return "GS-03", lb_name, expected, "wrong ip", "DRIFT"


    return "GS-03", lb_name, expected, "OK", "COMPLIANT"


def check_vlan(conn, policy):
    vlan = policy["switch_policy"]["critical_vlan"]
    vlan_id = str(vlan["id"])
    vlan_name = vlan["name"]
    item = f"VLAN {vlan_id}"

    out = conn.send_command(f"show vlan id {vlan_id}")
    match = re.search(rf"^\s*{vlan_id}\s+(\S+)\s+", out, re.MULTILINE)
    if not match:
        return "GS-04", item, vlan_name, "missing", "DRIFT"

    actual_name = match.group(1).strip()
    if actual_name != vlan_name:
        return "GS-04", item, vlan_name, f"renamed to {actual_name}", "DRIFT"

    return "GS-04", item, vlan_name, actual_name, "COMPLIANT"


def poll_device(dev, policy):
    try:
        with ConnectHandler(**dev["netmiko"]) as c:
            if dev["netmiko"]["secret"]:
                c.enable()
            checks = [
                check_hostname(c, dev["name"], policy),
                check_syslog(c, policy),
            ]
            if dev["role"] == "router":
                checks.append(check_loopback(c, policy))
            else:
                checks.append(check_vlan(c, policy))
        return dev["name"], checks, None
    except Exception as e:
        err = str(e).splitlines()[0][:60] if str(e) else "UNREACHABLE"
        third_code = "GS-03" if dev["role"] == "router" else "GS-04"
        third_item = (
            policy["router_policy"]["loopback"]["name"]
            if dev["role"] == "router"
            else f"VLAN {policy['switch_policy']['critical_vlan']['id']}"
        )
        fallback = [
            ("GS-01", "hostname", f"{dev['name']}-{policy['npm_xyz']}", err, "UNREACHABLE"),
            ("GS-02", "syslog", f"logging host {policy['syslog_server']}", err, "UNREACHABLE"),
            (third_code, third_item, "-", err, "UNREACHABLE"),
        ]

        return dev["name"], fallback, e


def poll_all(devices, policy):
    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as pool:
        results = list(pool.map(lambda d: poll_device(d, policy), devices))
    return results


def ensure_csv_header(csv_file):
    if not os.path.exists(csv_file) or os.path.getsize(csv_file) == 0:
        with open(csv_file, "w", newline="") as f:
            writer = csv.writer(f)
            writer.writerow([
                "timestamp", "cycle", "device", "code",
                "item", "expected", "actual", "status", "action",
            ])


def main():
    policy = load_policy()
    devices = load_devices()
    xyz = policy["npm_xyz"]
    poll_interval = policy["guardian"]["poll_interval"]
    csv_file = f"monitoring_log_{xyz}.csv"
    ensure_csv_header(csv_file)

    dev_list = ", ".join(d["name"] for d in devices)
    print(f"[GUARDIAN-{xyz}] monitoring {dev_list} every {poll_interval}s")

    cycle = 0
    try:
        while True:
            cycle += 1
            now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            print(f"\n[{now_str}] === cycle {cycle} ===")

            t0 = time.time()
            results = poll_all(devices, policy)
            elapsed = time.time() - t0

            csv_rows = []
            for dev_name, checks, err in results:
                for code, item, expected, actual, status in checks:
                    if status == "COMPLIANT":
                        print(f"  [OK]          {dev_name:<4} {code} {item}")
                    elif status == "DRIFT":
                        print(f"  [DRIFT]       {dev_name:<4} {code} {item}: expected {expected}, actual {actual}")
                    else:
                        print(f"  [UNREACHABLE] {dev_name:<4} {code} {item}: {actual}")


                    action = "NONE"
                    csv_rows.append([
                        now_str, cycle, dev_name, code,
                        item, expected, actual, status, action,
                    ])


            with open(csv_file, "a", newline="") as f:
                csv.writer(f).writerows(csv_rows)

            print(f"  polled {len(devices)} devices in {elapsed:.1f}s")
            time.sleep(poll_interval)
    except KeyboardInterrupt:
        print("\n[GUARDIAN] stopped.")


if __name__ == "__main__":
    main()



import csv

import os

import re

import subprocess

import time

from concurrent.futures import ThreadPoolExecutor

from datetime import datetime



import yaml

from netmiko import ConnectHandler



PLAYBOOK = "deploy_golden.yaml"

INVENTORY_FILE = "inventory.yaml"

POLICY_FILE = "desired_state.yaml"

MAX_WORKERS = 1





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





def run_ansible(hosts):

    limit_str = ",".join(sorted(hosts))

    cmd = [

        "ansible-playbook",

        "-i", INVENTORY_FILE,

        PLAYBOOK,

        "--limit", limit_str,

    ]

    cmd_str = " ".join(cmd)

    try:

        p = subprocess.run(cmd, capture_output=True, text=True, timeout=300)

        if "PLAY RECAP" in p.stdout:

            recap_body = p.stdout.split("PLAY RECAP")[-1].strip()

            recap = "PLAY RECAP " + recap_body

        else:

            combined = (p.stdout + "\n" + p.stderr).strip()

            recap = combined if combined else "(no output)"

        return p.returncode, recap, cmd_str

    except subprocess.TimeoutExpired:

        return 124, "TIMEOUT after 300s", cmd_str





def ensure_csv_header(csv_file):

    if not os.path.exists(csv_file) or os.path.getsize(csv_file) == 0:

        with open(csv_file, "w", newline="") as f:

            writer = csv.writer(f)

            writer.writerow([

                "timestamp", "cycle", "device", "code",

                "item", "expected", "actual", "status", "action",

            ])





def get_next_incident_id(report_file):

    if not os.path.exists(report_file):

        return 0

    with open(report_file, "r") as f:

        matches = re.findall(r"^## Incident #(\d+)", f.read(), re.MULTILINE)

    return max((int(m) for m in matches), default=0)





def append_report(report_file, text):

    with open(report_file, "a") as f:

        f.write(text)





def main():

    policy = load_policy()

    devices = load_devices()

    xyz = policy["npm_xyz"]

    poll_interval = policy["guardian"]["poll_interval"]

    max_heal = policy["guardian"]["max_heal_attempts"]

    csv_file = f"monitoring_log_{xyz}.csv"

    report_file = f"incident_report_{xyz}.md"

    ensure_csv_header(csv_file)



    dev_list = ", ".join(d["name"] for d in devices)

    print(f"[GUARDIAN-{xyz}] monitoring {dev_list} every {poll_interval}s")



    cycle = 0

    incident_counter = get_next_incident_id(report_file)

    open_incident = None



    try:

        while True:

            cycle += 1

            now_dt = datetime.now()

            now_str = now_dt.strftime("%Y-%m-%d %H:%M:%S")

            print(f"\n[{now_str}] === cycle {cycle} ===")



            t0 = time.time()

            results = poll_all(devices, policy)

            elapsed = time.time() - t0



            drifted_devices = set()

            drifted_rows = []

            has_unreachable = False



            for dev_name, checks, err in results:

                for code, item, expected, actual, status in checks:

                    if status == "COMPLIANT":

                        print(f"  [OK]          {dev_name:<4} {code} {item}")

                    elif status == "DRIFT":

                        print(f"  [DRIFT]       {dev_name:<4} {code} {item}: expected {expected}, actual {actual}")

                        drifted_devices.add(dev_name)

                        drifted_rows.append((dev_name, code, item, expected, actual))

                    else:

                        print(f"  [UNREACHABLE] {dev_name:<4} {code} {item}: {actual}")

                        has_unreachable = True



            print(f"  polled {len(devices)} devices in {elapsed:.1f}s")



            cycle_action = "NONE"

            recovered_keys = set()



            if drifted_rows:

                if open_incident is None:

                    incident_counter += 1

                    open_incident = {

                        "id": incident_counter,

                        "start_dt": now_dt,

                        "start_str": now_str,

                        "attempts": 0,

                        "escalated": False,

                        "drifted_keys": set(),

                    }

                    lines = [

                        f"\n## Incident #{open_incident['id']} - detected {now_str}\n",

                        "| Device | Code | Item | Actual |\n",

                        "| --- | --- | --- | --- |\n",

                    ]

                    for d_name, d_code, d_item, _, d_actual in drifted_rows:

                        lines.append(f"| {d_name} | {d_code} | {d_item} | {d_actual} |\n")

                    append_report(report_file, "".join(lines))



                for d_name, d_code, _, _, _ in drifted_rows:

                    open_incident["drifted_keys"].add((d_name, d_code))



                if open_incident["attempts"] < max_heal:

                    open_incident["attempts"] += 1

                    attempt_no = open_incident["attempts"]

                    sorted_hosts = sorted(drifted_devices)

                    limit_str = ",".join(sorted_hosts)



                    print(f"  [AUTO-HEAL] attempt {attempt_no}/{max_heal}: {PLAYBOOK} --limit {limit_str}")

                    exit_code, recap, cmd_str = run_ansible(sorted_hosts)

                    for line in recap.splitlines():

                        print(f"    {line}")



                    append_report(

                        report_file,

                        f"\n### Remediation attempt {attempt_no}\n"

                        f"`{cmd_str}` -> exit {exit_code}\n\n"

                        f"```text\n{recap}\n```\n",

                    )

                    cycle_action = "TRIGGER_ANSIBLE"

                else:

                    print("  [ESCALATE] auto-heal limit reached, waiting for a human")

                    if not open_incident["escalated"]:

                        append_report(

                            report_file,

                            f"\n### Escalation ({now_str})\n"

                            f"Still drifting after {max_heal} remediation attempts.\n",

                        )

                        open_incident["escalated"] = True

                    cycle_action = "ESCALATE_HUMAN"



            elif open_incident is not None and not has_unreachable:

                ttr = int(round((now_dt - open_incident["start_dt"]).total_seconds()))

                time_only = now_dt.strftime("%H:%M:%S")

                print(f"  [RECOVERED] incident #{open_incident['id']} closed, time to recover {ttr}s")

                append_report(

                    report_file,

                    f"\n### Verified recovered ({time_only})\n"

                    f"Time to recover: {ttr} s after {open_incident['attempts']} attempt(s).\n",

                )

                recovered_keys = set(open_incident["drifted_keys"])

                open_incident = None

                cycle_action = "VERIFIED_RECOVERED"



            csv_rows = []

            for dev_name, checks, err in results:

                for code, item, expected, actual, status in checks:

                    if status == "DRIFT":

                        row_action = cycle_action

                    elif cycle_action == "VERIFIED_RECOVERED" and (dev_name, code) in recovered_keys:

                        row_action = "VERIFIED_RECOVERED"

                    else:

                        row_action = "NONE"



                    csv_rows.append([

                        now_str, cycle, dev_name, code,

                        item, expected, actual, status, row_action,

                    ])



            with open(csv_file, "a", newline="") as f:

                csv.writer(f).writerows(csv_rows)



            time.sleep(poll_interval)

    except KeyboardInterrupt:

        print("\n[GUARDIAN] stopped.")





if __name__ == "__main__":

    main()


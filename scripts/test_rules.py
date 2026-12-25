#!/usr/bin/env python3
"""
test_rules.py - run every rule through Suricata and check the result.

Four captures are built from scratch, so the right answer is known in advance:

    attack    each IT rule must fire
    ot        each Modbus rule must fire
    benign    nothing may fire
    evasion   catches and misses must match what is written down

    python3 scripts/test_rules.py                    run the tests
    python3 scripts/test_rules.py --write-results    also rewrite docs/RESULTS.md

Exit code 0 means every check passed.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import gen_benign_pcap  # noqa: E402
import gen_evasion_pcap  # noqa: E402
import gen_ot_pcap  # noqa: E402
import gen_test_pcap  # noqa: E402

REFERENCE_DIRS = [Path("/opt/homebrew/etc/suricata"), Path("/usr/local/etc/suricata"), Path("/etc/suricata")]


def suricata(pcap: Path, logs: Path, rules: Path) -> list[dict]:
    """Run Suricata on one capture and return its alerts.

    One thread, on purpose. With several, each connection goes to a different thread
    and packets are checked out of order, so rules that count events over time
    ("5 in 60 seconds") can fire when they should not.
    """
    logs.mkdir(parents=True, exist_ok=True)
    cmd = ["suricata", "-c", str(ROOT / "config/suricata.yaml"), "-S", str(rules),
           "-r", str(pcap), "-l", str(logs), "-k", "none", "--runmode", "single"]
    for d in REFERENCE_DIRS:
        if (d / "classification.config").exists():
            cmd += ["--set", f"classification-file={d}/classification.config",
                    "--set", f"reference-config-file={d}/reference.config"]
            break
    run = subprocess.run(cmd, capture_output=True, text=True)
    if run.returncode != 0:
        sys.exit(f"Suricata failed on {pcap.name}:\n{run.stdout}{run.stderr}")
    alerts = []
    with open(logs / "eve.json", encoding="utf-8") as fh:
        for line in fh:
            event = json.loads(line)
            if event.get("event_type") == "alert":
                alerts.append(event)
    return alerts


def version() -> str:
    out = subprocess.run(["suricata", "-V"], capture_output=True, text=True).stdout
    return out.split("version", 1)[-1].split()[0]


def main() -> int:
    p = argparse.ArgumentParser(description="Test every rule in Suricata.")
    p.add_argument("--write-results", action="store_true", help="rewrite docs/RESULTS.md")
    args = p.parse_args()

    failures: list[str] = []
    out: list[str] = []

    with tempfile.TemporaryDirectory() as tmp_name:
        tmp = Path(tmp_name)
        rules = tmp / "all.rules"
        rules.write_text((ROOT / "rules/local.rules").read_text() + "\n" + (ROOT / "rules/ot.rules").read_text())

        for title, module, key in (("IT rules", gen_test_pcap, "attack"), ("Industrial (Modbus) rules", gen_ot_pcap, "ot")):
            truth = module.build(str(tmp / f"{key}.pcap"))
            fired = Counter(a["alert"]["signature_id"] for a in suricata(tmp / f"{key}.pcap", tmp / key, rules))
            wanted = Counter(sid for sid, _ in truth)
            out += [f"## {title}", "", "| SID | Test traffic | Result |", "| --- | --- | --- |"]
            for sid, desc in truth:
                ok = fired[sid] >= wanted[sid]
                out.append(f"| {sid} | {desc} | {'Fired' if ok else 'MISSED'} |")
                if not ok:
                    failures.append(f"{key}: SID {sid} did not fire ({desc})")
            for sid in sorted(set(fired) - set(wanted)):
                failures.append(f"{key}: SID {sid} fired but was not expected")
            hit = sum(1 for sid in wanted if fired[sid] >= wanted[sid])
            out += ["", f"{hit} of {len(wanted)} rules fired.", ""]
            print(f"{title:28} {hit} of {len(wanted)} rules fired")

        cases = gen_benign_pcap.build(str(tmp / "benign.pcap"))
        noise = suricata(tmp / "benign.pcap", tmp / "benign", rules)
        for a in noise:
            failures.append(f"benign: SID {a['alert']['signature_id']} fired on {a['src_ip']}:{a.get('src_port')}")
        out += ["## Harmless traffic", "", f"{len(noise)} alerts from {len(cases)} harmless scenarios:", ""]
        out += [f"- {c}" for c in cases] + [""]
        print(f"{'Harmless traffic':28} {len(noise)} false alerts in {len(cases)} scenarios")

        gen_evasion_pcap.build(str(tmp / "evasion.pcap"))
        seen = {(a["src_ip"], a["alert"]["signature_id"]) for a in suricata(tmp / "evasion.pcap", tmp / "evasion", rules)}
        out += ["## Attempts to avoid detection", "", "| Change to the attack | Caught? | Why |", "| --- | --- | --- |"]
        caught = 0
        for name, src, sid, expected, why in gen_evasion_pcap.CASES:
            got = (src, sid) in seen
            caught += got
            out.append(f"| {name} | {'Yes' if got else 'No'} | {why} |")
            if got != expected:
                failures.append(f"evasion: '{name}' expected caught={expected}, got {got}")
        out += ["", f"{caught} of {len(gen_evasion_pcap.CASES)} were caught. The misses are known limits, not surprises.", ""]
        print(f"{'Evasion attempts':28} {caught} of {len(gen_evasion_pcap.CASES)} caught")

    if args.write_results:
        head = ["# Test results", "", f"Written by `scripts/test_rules.py` on Suricata {version()}. Do not edit by hand.", "",
                "All traffic here is generated by this project. It shows that the rules do what they claim.",
                "It does not show how they would perform on a real network.", ""]
        (ROOT / "docs/RESULTS.md").write_text("\n".join(head + out).rstrip() + "\n", encoding="utf-8")
        print("Wrote docs/RESULTS.md")

    if failures:
        print("\nFAILED")
        for f in failures:
            print(f"  - {f}")
        return 1
    print("\nAll checks passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

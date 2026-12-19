"""Variant labs: the same attacks with new attacker infrastructure.

A detector that only works on the exact lab it was tuned on proves little.
A variant lab keeps every scenario's *behaviour* but changes what a lazy
detector might have memorised:

- every attacker IP becomes a different random address in 203.0.113.0/24 or
  192.0.2.0/24, so threat intelligence knows none of them;
- malicious file hashes and domains are replaced with fresh random ones, so
  they are unknown to threat intelligence too;
- the brute force uses a different number of guesses and the spray tries a
  different subset of accounts.

Benign scenarios keep the addresses that make them benign (the approved
scanner, the employees' own networks). Run from the project folder:

  uv run --locked python -m sentinelx.synthetic.variants --seed 7 --out data-variant-7
"""

import argparse
import json
import random
from pathlib import Path

from sentinelx.synthetic.company import (
    ATTACKER_IPS,
    CREDENTIAL_MISUSE_IP,
    MALICIOUS_DOMAINS,
    MALICIOUS_HASHES,
)
from sentinelx.synthetic.generate import write_lab

FILES = ("siem/auth_events.jsonl", "endpoint/endpoint_events.jsonl", "network/flows.jsonl")


def _replacements(rng: random.Random) -> dict[str, str]:
    taken = set(ATTACKER_IPS.values()) | {CREDENTIAL_MISUSE_IP}
    mapping: dict[str, str] = {}
    for old in [*ATTACKER_IPS.values(), CREDENTIAL_MISUSE_IP]:
        while True:
            prefix = rng.choice(["203.0.113.", "192.0.2."])
            new = f"{prefix}{rng.randint(2, 254)}"
            if new not in taken:
                taken.add(new)
                mapping[old] = new
                break
    for old in MALICIOUS_HASHES:
        mapping[old] = f"{rng.getrandbits(256):064x}"
    words = ["billing", "secure", "update", "files", "share", "portal", "docs", "sync"]
    for old in MALICIOUS_DOMAINS:
        mapping[old] = f"{rng.choice(words)}-{rng.choice(words)}-{rng.randint(10, 99)}.example"
    return mapping


def _drop(lines: list[dict], ids: set[str], keep: int, rng: random.Random, key: str) -> set[str]:
    """Randomly remove all but `keep` of the rows whose id is in `ids`; return the removed ids."""
    candidates = [row[key] for row in lines if row[key] in ids]
    removed = set(rng.sample(candidates, max(0, len(candidates) - keep)))
    lines[:] = [row for row in lines if row[key] not in removed]
    return removed


def write_variant(root: Path, seed: int) -> dict:
    """Write a variant lab under `root` and return the replacement map used."""
    write_lab(root)
    rng = random.Random(seed)
    mapping = _replacements(rng)

    def rewrite(text: str) -> str:
        # Longest first, so one value can never be a prefix of another.
        for old in sorted(mapping, key=len, reverse=True):
            text = text.replace(old, mapping[old])
        return text

    truth_path = root / "siem" / "ground_truth.json"
    truth = json.loads(rewrite(truth_path.read_text(encoding="utf-8")))
    scenarios = {s["name"]: s for s in truth["scenarios"]}

    auth_path = root / FILES[0]
    flows_path = root / FILES[2]
    auth = [json.loads(line) for line in rewrite(auth_path.read_text()).splitlines() if line]
    flows = [json.loads(line) for line in rewrite(flows_path.read_text()).splitlines() if line]

    # Vary intensity: keep 12 to 40 of the 40 guesses (all above the rule's
    # threshold of 10), and 5 to 9 of the sprayed accounts.
    brute = scenarios["brute_force"]
    failures = {
        e["event_id"]
        for e in auth
        if e["event_id"] in set(brute["event_ids"]) and e["outcome"] == "failure"
    }
    gone = _drop(auth, failures, rng.randint(12, 40), rng, "event_id")
    brute["event_ids"] = [i for i in brute["event_ids"] if i not in gone]
    spray = scenarios["password_spray"]
    gone = _drop(auth, set(spray["event_ids"]), rng.randint(5, 9), rng, "event_id")
    spray["event_ids"] = [i for i in spray["event_ids"] if i not in gone]

    auth_path.write_text("".join(json.dumps(e) + "\n" for e in auth), encoding="utf-8")
    flows_path.write_text("".join(json.dumps(f) + "\n" for f in flows), encoding="utf-8")
    edr_path = root / FILES[1]
    edr_path.write_text(rewrite(edr_path.read_text(encoding="utf-8")), encoding="utf-8")
    truth["variant_seed"] = seed
    truth_path.write_text(json.dumps(truth, indent=2), encoding="utf-8")
    return mapping


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--seed", type=int, default=7)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    mapping = write_variant(args.out, args.seed)
    print(f"Wrote variant lab (seed {args.seed}) to {args.out}")
    for old, new in mapping.items():
        print(f"  {old} -> {new}")


if __name__ == "__main__":
    main()

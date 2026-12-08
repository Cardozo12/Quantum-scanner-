#!/usr/bin/env python3
"""
quantum_scan_evm.py - v0.1
Checks whether an EVM address has an exposed public key (quantum risk).

Logic:
  - EOA with nonce > 0 on ANY chain -> it has signed a tx, so its secp256k1
    public key is recoverable from the signature -> EXPOSED (on every chain,
    since the same key controls the same address everywhere).
  - EOA with nonce == 0 everywhere -> key not exposed on-chain (yet).
  - Has contract code -> smart contract wallet (key model depends on the
    contract). Code starting with 0xef0100 = EIP-7702 delegated EOA, which
    is still a key-controlled account.

Usage:
  pip install requests
  python quantum_scan_evm.py 0xYourAddress
  python quantum_scan_evm.py 0xAddr1 0xAddr2 --json
"""
import argparse
import json
import re
import sys
from concurrent.futures import ThreadPoolExecutor

import requests

# Public RPCs - swap in your own (Alchemy/QuickNode/etc.) for reliability.
CHAINS = {
    "ethereum":  {"rpc": "https://ethereum-rpc.publicnode.com", "symbol": "ETH"},
    "bsc":       {"rpc": "https://bsc-dataseed.binance.org",    "symbol": "BNB"},
    "polygon":   {"rpc": "https://polygon-rpc.com",             "symbol": "POL"},
    "arbitrum":  {"rpc": "https://arb1.arbitrum.io/rpc",        "symbol": "ETH"},
    "optimism":  {"rpc": "https://mainnet.optimism.io",         "symbol": "ETH"},
    "base":      {"rpc": "https://mainnet.base.org",            "symbol": "ETH"},
    "avalanche": {"rpc": "https://api.avax.network/ext/bc/C/rpc", "symbol": "AVAX"},
    "hyperevm":  {"rpc": "https://rpc.hyperliquid.xyz/evm",     "symbol": "HYPE"},
}

ADDR_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")
TIMEOUT = 10


def rpc_batch(url, address):
    """One batched JSON-RPC request: nonce, balance, code."""
    payload = [
        {"jsonrpc": "2.0", "id": 1, "method": "eth_getTransactionCount", "params": [address, "latest"]},
        {"jsonrpc": "2.0", "id": 2, "method": "eth_getBalance", "params": [address, "latest"]},
        {"jsonrpc": "2.0", "id": 3, "method": "eth_getCode", "params": [address, "latest"]},
    ]
    r = requests.post(url, json=payload, timeout=TIMEOUT)
    r.raise_for_status()
    by_id = {item["id"]: item for item in r.json()}
    for i in (1, 2, 3):
        if "error" in by_id[i]:
            raise RuntimeError(by_id[i]["error"])
    return (
        int(by_id[1]["result"], 16),
        int(by_id[2]["result"], 16) / 1e18,
        by_id[3]["result"],
    )


def scan_chain(name, cfg, address):
    try:
        nonce, balance, code = rpc_batch(cfg["rpc"], address)
    except Exception as e:  # noqa: BLE001
        return {"chain": name, "error": str(e)[:120]}

    if code in ("0x", "0x0", ""):
        kind = "eoa"
    elif code.lower().startswith("0xef0100"):
        kind = "eoa_7702"
    else:
        kind = "contract"

    return {
        "chain": name,
        "symbol": cfg["symbol"],
        "nonce": nonce,
        "balance": balance,
        "kind": kind,
    }


def assess(address, results):
    ok = [r for r in results if "error" not in r]
    kinds = {r["kind"] for r in ok}

    # Key-controlled if EOA or 7702 on any chain
    key_controlled = bool(kinds & {"eoa", "eoa_7702"})
    max_nonce = max((r["nonce"] for r in ok), default=0)
    exposed = key_controlled and max_nonce > 0
    has_funds = any(r["balance"] > 0 for r in ok)

    if kinds == {"contract"}:
        status = "CONTRACT"
        risk = "REVIEW"
        action = "Smart contract wallet. Risk depends on its owner/signer keys and upgrade path."
    elif exposed and has_funds:
        status, risk = "EXPOSED", "HIGH"
        action = "Public key is on-chain and funds remain. Move to a fresh address / PQ-ready account when available."
    elif exposed:
        status, risk = "EXPOSED", "MEDIUM"
        action = "Public key is on-chain but native balance is zero. Check token balances; do not reuse this address."
    elif has_funds:
        status, risk = "NOT_EXPOSED", "LOW"
        action = "No outgoing tx seen, key not exposed on-chain. Avoid reusing after first send."
    else:
        status, risk = "NOT_EXPOSED", "NONE"
        action = "Empty and never sent a tx."

    return {
        "address": address,
        "status": status,
        "risk": risk,
        "action": action,
        "chains_with_tx": [r["chain"] for r in ok if r["nonce"] > 0],
        "chains_failed": [r["chain"] for r in results if "error" in r],
        "per_chain": results,
    }


def scan_address(address):
    with ThreadPoolExecutor(max_workers=len(CHAINS)) as ex:
        futures = [ex.submit(scan_chain, n, c, address) for n, c in CHAINS.items()]
        results = [f.result() for f in futures]
    return assess(address, results)


def print_report(rep):
    print(f"\n{rep['address']}")
    print(f"  Status: {rep['status']}   Risk: {rep['risk']}")
    print(f"  Action: {rep['action']}")
    if rep["chains_with_tx"]:
        print(f"  Has sent txs on: {', '.join(rep['chains_with_tx'])}")
    if rep["chains_failed"]:
        print(f"  RPC failed (result may be incomplete): {', '.join(rep['chains_failed'])}")
    for r in rep["per_chain"]:
        if "error" in r:
            continue
        print(f"    {r['chain']:<10} nonce={r['nonce']:<6} bal={r['balance']:.4f} {r['symbol']} ({r['kind']})")


def main():
    ap = argparse.ArgumentParser(description="EVM quantum-exposure scanner")
    ap.add_argument("addresses", nargs="+")
    ap.add_argument("--json", action="store_true", help="output JSON")
    args = ap.parse_args()

    reports = []
    for a in args.addresses:
        if not ADDR_RE.match(a):
            print(f"Skipping invalid address: {a}", file=sys.stderr)
            continue
        reports.append(scan_address(a))

    if args.json:
        print(json.dumps(reports, indent=2))
    else:
        for rep in reports:
            print_report(rep)


if __name__ == "__main__":
    main()

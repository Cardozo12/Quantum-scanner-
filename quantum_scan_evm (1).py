#!/usr/bin/env python3
"""
quantum_scan_evm.py - v0.2
Checks whether an EVM address has an exposed public key (quantum risk)
and how much value (native + major tokens) sits behind that key.

New in v0.2:
  - Multiple RPC endpoints per chain (automatic fallback; fixes Polygon)
  - ERC-20 balances for major tokens (stablecoins, wrapped assets)
  - USD pricing via CoinGecko (stablecoins assumed $1)
  - Risk tiers weighted by USD value at risk

Usage:
  pip install requests
  python quantum_scan_evm.py 0xYourAddress
  python quantum_scan_evm.py 0xAddr1 0xAddr2 --json

Optional: override RPCs with env vars, e.g. RPC_POLYGON=https://your-endpoint
"""
import argparse
import json
import os
import re
import sys
from concurrent.futures import ThreadPoolExecutor

import requests

TIMEOUT = 10

# price_id = CoinGecko id. "usd" = fixed $1 stablecoin.
CHAINS = {
    "ethereum": {
        "rpcs": ["https://ethereum-rpc.publicnode.com", "https://eth.llamarpc.com"],
        "symbol": "ETH", "price_id": "ethereum",
        "tokens": [
            ("USDT", "0xdAC17F958D2ee523a2206206994597C13D831ec7", 6, "usd"),
            ("USDC", "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48", 6, "usd"),
            ("DAI",  "0x6B175474E89094C44Da98b954EedeAC495271d0F", 18, "usd"),
            ("WETH", "0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2", 18, "ethereum"),
            ("WBTC", "0x2260FAC5E5542a773Aa44fBCfeDf7C193bc2C599", 8, "bitcoin"),
        ],
    },
    "bsc": {
        "rpcs": ["https://bsc-dataseed.binance.org", "https://bsc-rpc.publicnode.com"],
        "symbol": "BNB", "price_id": "binancecoin",
        "tokens": [
            ("USDT", "0x55d398326f99059fF775485246999027B3197955", 18, "usd"),
            ("USDC", "0x8AC76a51cc950d9822D68b83fE1Ad97B32Cd580d", 18, "usd"),
            ("WBNB", "0xbb4CdB9CBd36B01bD1cBaEBF2De08d9173bc095c", 18, "binancecoin"),
            ("BTCB", "0x7130d2A12B9BCbFAe4f2634d864A1Ee1Ce3Ead9c", 18, "bitcoin"),
        ],
    },
    "polygon": {
        "rpcs": ["https://polygon-bor-rpc.publicnode.com", "https://polygon-rpc.com",
                 "https://rpc.ankr.com/polygon"],
        "symbol": "POL", "price_id": "polygon-ecosystem-token",
        "tokens": [
            ("USDT", "0xc2132D05D31c914a87C6611C10748AEb04B58e8F", 6, "usd"),
            ("USDC", "0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359", 6, "usd"),
            ("WETH", "0x7ceB23fD6bC0adD59E62ac25578270cFf1b9f619", 18, "ethereum"),
        ],
    },
    "arbitrum": {
        "rpcs": ["https://arb1.arbitrum.io/rpc", "https://arbitrum-one-rpc.publicnode.com"],
        "symbol": "ETH", "price_id": "ethereum",
        "tokens": [
            ("USDT", "0xFd086bC7CD5C481DCC9C85ebE478A1C0b69FCbb9", 6, "usd"),
            ("USDC", "0xaf88d065e77c8cC2239327C5EDb3A432268e5831", 6, "usd"),
            ("WBTC", "0x2f2a2543B76A4166549F7aaB2e75Bef0aefC5B0f", 8, "bitcoin"),
        ],
    },
    "optimism": {
        "rpcs": ["https://mainnet.optimism.io", "https://optimism-rpc.publicnode.com"],
        "symbol": "ETH", "price_id": "ethereum",
        "tokens": [
            ("USDT", "0x94b008aA00579c1307B0EF2c499aD98a8ce58e58", 6, "usd"),
            ("USDC", "0x0b2C639c533813f4Aa9D7837CAf62653d097Ff85", 6, "usd"),
        ],
    },
    "base": {
        "rpcs": ["https://mainnet.base.org", "https://base-rpc.publicnode.com"],
        "symbol": "ETH", "price_id": "ethereum",
        "tokens": [
            ("USDC", "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", 6, "usd"),
        ],
    },
    "avalanche": {
        "rpcs": ["https://api.avax.network/ext/bc/C/rpc",
                 "https://avalanche-c-chain-rpc.publicnode.com"],
        "symbol": "AVAX", "price_id": "avalanche-2",
        "tokens": [
            ("USDT", "0x9702230A8Ea53601f5cD2dc00fDBC13d4dF4A8c7", 6, "usd"),
            ("USDC", "0xB97EF9Ef8734C71904D8002F8b6Bc66Dd9c48a6E", 6, "usd"),
        ],
    },
    "hyperevm": {
        "rpcs": ["https://rpc.hyperliquid.xyz/evm"],
        "symbol": "HYPE", "price_id": "hyperliquid",
        "tokens": [],
    },
}

# Env override: RPC_<CHAIN>=url puts your endpoint first
for _name, _cfg in CHAINS.items():
    _env = os.environ.get(f"RPC_{_name.upper()}")
    if _env:
        _cfg["rpcs"].insert(0, _env)

ADDR_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")


def fetch_prices():
    """USD prices from CoinGecko. Returns {} on failure (USD shown as unknown)."""
    ids = {c["price_id"] for c in CHAINS.values()}
    ids |= {t[3] for c in CHAINS.values() for t in c["tokens"] if t[3] != "usd"}
    try:
        r = requests.get(
            "https://api.coingecko.com/api/v3/simple/price",
            params={"ids": ",".join(sorted(ids)), "vs_currencies": "usd"},
            timeout=TIMEOUT,
        )
        r.raise_for_status()
        return {k: v["usd"] for k, v in r.json().items() if "usd" in v}
    except Exception:  # noqa: BLE001
        return {}


def build_batch(address, tokens):
    padded = "0x70a08231" + "0" * 24 + address[2:].lower()  # balanceOf(address)
    batch = [
        {"jsonrpc": "2.0", "id": 1, "method": "eth_getTransactionCount", "params": [address, "latest"]},
        {"jsonrpc": "2.0", "id": 2, "method": "eth_getBalance", "params": [address, "latest"]},
        {"jsonrpc": "2.0", "id": 3, "method": "eth_getCode", "params": [address, "latest"]},
    ]
    for i, (_sym, contract, _dec, _pid) in enumerate(tokens):
        batch.append({
            "jsonrpc": "2.0", "id": 100 + i, "method": "eth_call",
            "params": [{"to": contract, "data": padded}, "latest"],
        })
    return batch


def scan_chain(name, cfg, address, prices):
    tokens = cfg["tokens"]
    batch = build_batch(address, tokens)
    last_err = "no rpc"

    for url in cfg["rpcs"]:
        try:
            r = requests.post(url, json=batch, timeout=TIMEOUT)
            r.raise_for_status()
            by_id = {item["id"]: item for item in r.json()}
            for i in (1, 2, 3):
                if "error" in by_id[i]:
                    raise RuntimeError(str(by_id[i]["error"])[:80])
        except Exception as e:  # noqa: BLE001
            last_err = f"{url}: {str(e)[:80]}"
            continue

        nonce = int(by_id[1]["result"], 16)
        native = int(by_id[2]["result"], 16) / 1e18
        code = by_id[3]["result"]
        if code in ("0x", "0x0", ""):
            kind = "eoa"
        elif code.lower().startswith("0xef0100"):
            kind = "eoa_7702"
        else:
            kind = "contract"

        native_px = prices.get(cfg["price_id"])
        native_usd = native * native_px if native_px is not None else None

        held = []
        for i, (sym, _c, dec, pid) in enumerate(tokens):
            item = by_id.get(100 + i, {})
            res = item.get("result")
            if "error" in item or not res or res == "0x":
                continue
            amount = int(res, 16) / (10 ** dec)
            if amount <= 0:
                continue
            px = 1.0 if pid == "usd" else prices.get(pid)
            held.append({
                "symbol": sym,
                "amount": amount,
                "usd": amount * px if px is not None else None,
            })

        return {
            "chain": name, "symbol": cfg["symbol"], "nonce": nonce, "kind": kind,
            "native": native, "native_usd": native_usd, "tokens": held,
            "rpc": url,
        }

    return {"chain": name, "error": last_err}


def chain_usd(r):
    total = r.get("native_usd") or 0.0
    total += sum(t["usd"] or 0.0 for t in r.get("tokens", []))
    return total


def assess(address, results, prices_ok=True):
    ok = [r for r in results if "error" not in r]
    kinds = {r["kind"] for r in ok}
    key_controlled = bool(kinds & {"eoa", "eoa_7702"})
    exposed = key_controlled and max((r["nonce"] for r in ok), default=0) > 0
    total_usd = sum(chain_usd(r) for r in ok)
    has_funds = total_usd > 0 or any(r["native"] > 0 or r["tokens"] for r in ok)

    if ok and kinds == {"contract"}:
        status, risk = "CONTRACT", "REVIEW"
        action = "Smart contract wallet. Risk depends on its owner/signer keys and upgrade path."
    elif exposed:
        status = "EXPOSED"
        if not prices_ok:
            risk = "HIGH" if has_funds else "MEDIUM"
        elif total_usd >= 100_000:
            risk = "CRITICAL"
        elif total_usd >= 10_000:
            risk = "HIGH"
        elif total_usd >= 100:
            risk = "MEDIUM"
        else:
            risk = "LOW"
        action = ("Public key is on-chain with value behind it. Move funds to a fresh address "
                  "and stop reusing this one; migrate to a PQ-ready account when available.")
    elif has_funds:
        status, risk = "NOT_EXPOSED", "LOW"
        action = "No outgoing tx seen, so the key is not exposed on-chain. Do not reuse after first send."
    else:
        status, risk = "NOT_EXPOSED", "NONE"
        action = "Empty and never sent a tx."

    return {
        "address": address,
        "status": status,
        "risk": risk,
        "total_usd": round(total_usd, 2) if prices_ok else None,
        "action": action,
        "chains_with_tx": [r["chain"] for r in ok if r["nonce"] > 0],
        "chains_failed": [r["chain"] for r in results if "error" in r],
        "per_chain": results,
    }


def scan_address(address, prices):
    with ThreadPoolExecutor(max_workers=len(CHAINS)) as ex:
        futures = [ex.submit(scan_chain, n, c, address, prices) for n, c in CHAINS.items()]
        results = [f.result() for f in futures]
    return assess(address, results, prices_ok=bool(prices))


def fmt_usd(v):
    return "n/a" if v is None else f"${v:,.0f}"


def print_report(rep):
    print(f"\n{rep['address']}")
    print(f"  Status: {rep['status']}   Risk: {rep['risk']}   Value behind key: {fmt_usd(rep['total_usd'])}")
    print(f"  Action: {rep['action']}")
    if rep["chains_with_tx"]:
        print(f"  Has sent txs on: {', '.join(rep['chains_with_tx'])}")
    if rep["chains_failed"]:
        print(f"  RPC failed (result incomplete): {', '.join(rep['chains_failed'])}")
    for r in rep["per_chain"]:
        if "error" in r:
            continue
        print(f"    {r['chain']:<10} nonce={r['nonce']:<6} {r['native']:.4f} {r['symbol']} "
              f"({fmt_usd(r['native_usd'])}) [{r['kind']}]")
        for t in r["tokens"]:
            print(f"        {t['symbol']:<5} {t['amount']:,.2f} ({fmt_usd(t['usd'])})")


def main():
    ap = argparse.ArgumentParser(description="EVM quantum-exposure scanner")
    ap.add_argument("addresses", nargs="+")
    ap.add_argument("--json", action="store_true", help="output JSON")
    args = ap.parse_args()

    prices = fetch_prices()
    if not prices:
        print("Warning: could not fetch USD prices; values will show as n/a.", file=sys.stderr)

    reports = []
    for a in args.addresses:
        if not ADDR_RE.match(a):
            print(f"Skipping invalid address: {a}", file=sys.stderr)
            continue
        reports.append(scan_address(a, prices))

    if args.json:
        print(json.dumps(reports, indent=2))
    else:
        for rep in reports:
            print_report(rep)


if __name__ == "__main__":
    main()

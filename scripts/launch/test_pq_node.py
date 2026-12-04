#!/usr/bin/env python3
"""Exercise protocol 90 validator signatures and Bitcoin account enrollment on a local node."""

import argparse
import base64
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.request
from contextlib import ExitStack, contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = Path(__file__).resolve().parents[2]
VALIDATOR = "validator.bitinfinity"
CHAIN = "bitinfinity-mainnet-pq-local"


def check(condition, message):
    if not condition:
        raise RuntimeError(message)


def command(*args):
    process = subprocess.run(args, capture_output=True, text=True, timeout=120)
    check(process.returncode == 0, f"{args[0].name} {args[1]} failed: {process.stderr[-2000:]}")
    return process.stdout.strip()


def ports(count):
    with ExitStack() as stack:
        sockets = [stack.enter_context(socket.socket()) for _ in range(count)]
        for listener in sockets:
            listener.bind(("127.0.0.1", 0))
        return [listener.getsockname()[1] for listener in sockets]


def rpc(port, method, params, auth=None, timeout=60):
    body = json.dumps({"jsonrpc": "2.0", "id": "pq-test", "method": method, "params": params})
    headers = {"Content-Type": "application/json"}
    if auth:
        headers["Authorization"] = auth
    request = urllib.request.Request(f"http://127.0.0.1:{port}/", body.encode(), headers)
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return json.load(response)


def result(response):
    if "error" in response and response["error"] is not None:
        raise RuntimeError(str(response["error"])[:1000])
    return response["result"]


def finalized(outcome):
    check(outcome["final_execution_status"] == "FINAL" and "SuccessValue" in outcome["status"],
          "transaction did not finalize successfully")


@contextmanager
def service(command_line, env=None):
    with tempfile.TemporaryFile(mode="w+") as log:
        process = subprocess.Popen(command_line, stdout=log, stderr=log, env=env)

        def running():
            if process.poll() is not None:
                log.seek(0)
                raise RuntimeError(f"{command_line[0].name} exited ({process.returncode}):\n"
                                   + "".join(log.readlines()[-12:]))

        try:
            yield running
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=8)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()


def wait_for(service_running, probe, description):
    until = time.monotonic() + 120
    while time.monotonic() < until:
        service_running()
        try:
            value = probe()
            if value:
                return value
        except (urllib.error.URLError, TimeoutError, ConnectionError):
            pass
        time.sleep(0.3)
    raise RuntimeError(f"timed out waiting for {description}")


@contextmanager
def finality_relay(node_port):
    """Request FINAL for the bridge's asynchronous classical transaction submission."""
    class Relay(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_POST(self):
            request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            method, params = request["method"], request["params"]
            try:
                if method == "broadcast_tx_async":
                    response = rpc(node_port, "send_tx", {"signed_tx_base64": params[0],
                                                         "wait_until": "FINAL"})
                    if response.get("result"):
                        outcome = response["result"]
                        finalized(outcome)
                        response["result"] = outcome["transaction"]["hash"]
                else:
                    response = rpc(node_port, method, params)
            except (OSError, ValueError, KeyError, RuntimeError) as error:
                self.send_error(502, explain=str(error))
                return
            response["id"] = request["id"]
            payload = json.dumps(response).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    with ThreadingHTTPServer(("127.0.0.1", 0), Relay) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield server.server_port
        finally:
            server.shutdown()
            thread.join()


def initialize(root, args, node_port, p2p_port):
    home = root / "node"
    wrapper = args.bin_dir / "bitinfinity-neard"
    command(wrapper, "init", "--home", home, "--chain-id", CHAIN,
            "--account-id", VALIDATOR, "--neard-bin", args.neard)
    pending = root / "validator.json"
    public = command(wrapper, "generate-hybrid-validator-key", "--account-id", VALIDATOR,
                     "--output", pending)
    for destination in [home / "validator_key.json", home / "keys" / "validator_key.json"]:
        destination.write_bytes(pending.read_bytes())

    funded = root / "funded.json"
    command(args.bin_dir / "bitinfinity-tools", "generate-keypair", "--output", funded)
    wallet = json.loads(funded.read_text())
    address = wallet["bitcoin_address"]
    wif = root / "bitcoin.wif"
    wif.write_text(wallet["private_key_wif"])

    path = home / "genesis.json"
    genesis = json.loads(path.read_text())
    genesis["protocol_version"] = 90
    genesis["epoch_length"] = 150
    genesis["validators"][0]["public_key"] = public
    balance = 5 * 10**24
    genesis["records"].append({"Account": {"account_id": address, "account": {
        "amount": str(balance), "locked": "0", "code_hash": "1" * 32,
        "storage_usage": 0, "version": "V1"}}})
    genesis["total_supply"] = str(int(genesis["total_supply"]) + balance)
    path.write_text(json.dumps(genesis))

    path = home / "config.json"
    config = json.loads(path.read_text())
    config["rpc"]["addr"] = f"127.0.0.1:{node_port}"
    config["network"]["addr"] = f"127.0.0.1:{p2p_port}"
    config["network"]["boot_nodes"] = ""
    config["telemetry"]["endpoints"] = []
    path.write_text(json.dumps(config))
    return home, address, wif


def require_invalid_signature(response):
    error = json.dumps(response.get("error")).lower().replace("_", "").replace(" ", "")
    check("invalidsignature" in error, f"expected InvalidSignature, got {error[:500]}")


def exercise_wallet(root, bridge, btc, node_port, address, wif):
    def status():
        return result(btc("getquantumstatus", [address]))

    def submit(operation, key, replacement=None):
        block = result(rpc(node_port, "block", {"finality": "final"}))["header"]["hash"]
        keys = result(rpc(node_port, "query", {"request_type": "view_access_key_list",
                                               "account_id": address, "finality": "final"}))["keys"]
        nonce = 1 + max(entry["access_key"]["nonce"] for entry in keys)
        args = ["--operation", operation, "--signer", address, "--nonce", str(nonce),
                "--block-hash", block, "--wif-file", wif, "--seed-file", key]
        if operation == "spend":
            args += ["--receiver", VALIDATOR, "--amount-yocto", str(10**16)]
        if replacement:
            args += ["--replacement-seed-file", replacement]
        signed = command(bridge, "sign-quantum-transfer", *args)
        return btc("submitquantumtransaction", [signed])

    first, replacement = root / "first.seed", root / "replacement.seed"
    for key in [first, replacement]:
        command(bridge, "generate-quantum-key", "--output", key)

    check(not status()["enforcement_active"], "fresh Bitcoin account already enrolled")
    result(btc("importprivkey", [wif.read_text(), "local rehearsal", False]))
    transfer = [address, VALIDATOR, [{"type": "transfer", "amount_btc": 0.00001}]]
    classical = result(btc("sendneartx", transfer))["near_tx_hash"]
    finalized(result(rpc(node_port, "tx", {"tx_hash": classical, "sender_account_id": address,
                                          "wait_until": "FINAL"})))
    print("Classical spend finalized before enrollment.", flush=True)

    finalized(result(submit("enroll", first)))
    enrolled = status()
    check(enrolled["enforcement_active"] and enrolled["key_commitment"], "enrollment missing")
    require_invalid_signature(btc("sendneartx", transfer))
    finalized(result(submit("spend", first)))
    print("Enrollment and hybrid spend finalized. Node rejected the classical signature.", flush=True)

    finalized(result(submit("rotate", first, replacement)))
    rotated = status()
    check(rotated["enforcement_active"] and rotated["key_commitment"] != enrolled["key_commitment"],
          "rotation did not change the enrolled key commitment")
    require_invalid_signature(submit("spend", first))
    finalized(result(submit("spend", replacement)))
    print("Rotation and replacement-key spend finalized. Node rejected the retired key.", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--neard", type=Path, default=ROOT / "nearcore/target/debug/neard")
    parser.add_argument("--bin-dir", type=Path, default=ROOT / "target/debug",
                        help="directory containing bitinfinity-neard, bitinfinity-tools and bitinfinity-btcrpc")
    args = parser.parse_args()
    args.neard, args.bin_dir = args.neard.resolve(), args.bin_dir.resolve()
    bridge = args.bin_dir / "bitinfinity-btcrpc"
    for binary in [args.neard, bridge, args.bin_dir / "bitinfinity-neard", args.bin_dir / "bitinfinity-tools"]:
        if not binary.is_file() or not os.access(binary, os.X_OK):
            parser.error(f"missing executable: {binary}")
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="bitinfinity-pq-") as temp, ExitStack() as stack:
        root = Path(temp)
        node_port, p2p_port, bridge_port = ports(3)
        home, address, wif = initialize(root, args, node_port, p2p_port)
        node_running = stack.enter_context(service([args.neard, "--home", home, "run"]))

        def hybrid_block():
            response = rpc(node_port, "block", {"finality": "final"}, timeout=3)
            block = response.get("result")
            if not block or block["header"]["height"] < 3:
                return None
            check(block["author"] == VALIDATOR
                  and block["header"]["signature"].startswith("ed25519-ml-dsa-65:"),
                  "finalized block lacks the configured hybrid validator signature")
            return block["header"]["height"]

        height = wait_for(node_running, hybrid_block, "a finalized hybrid-signed block")
        version = result(rpc(node_port, "status", []))["protocol_version"]
        check(version == 90, f"expected active protocol 90, got {version}")
        print(f"Hybrid validator finalized block {height} on protocol {version}.", flush=True)
        relay_port = stack.enter_context(finality_relay(node_port))
        password = secrets.token_hex(24)
        auth = "Basic " + base64.b64encode(f"rehearsal:{password}".encode()).decode()
        env = {**os.environ, "HOME": str(root), "BTC_RPC_USER": "rehearsal",
               "BTC_RPC_PASS": password, "BTC_RPC_NOAUTH": "0"}
        bridge_running = stack.enter_context(service(
            [bridge, "--near-rpc-url", f"http://127.0.0.1:{relay_port}",
             "--btc-rpc-addr", f"127.0.0.1:{bridge_port}"], env))

        def btc(method, params):
            return rpc(bridge_port, method, params, auth)

        wait_for(bridge_running, lambda: result(btc("getquantumstatus", [address])),
                 "Bitcoin RPC bridge")
        exercise_wallet(root, bridge, btc, node_port, address, wif)


if __name__ == "__main__":
    main()

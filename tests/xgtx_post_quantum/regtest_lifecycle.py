#!/usr/bin/env python3
"""Exercise isolated HF17 daemon persistence, rollback and pruning RPC paths."""

import argparse
import json
import os
import shutil
import subprocess
import tempfile
import time
import urllib.request

ADDRESS = "CiYkAECwnPx1Y2g5no47CW8ucLaUzMFE2UAhz5Ja38y9FRQXLPraNJLSvLugzun3N2PiyMtR7EhkC6za1V6zVsCw6ZvsjQw"


def rpc(port, method, params=None, path="/json_rpc"):
    if path == "/json_rpc":
        payload = {"jsonrpc": "2.0", "id": "0", "method": method,
                   "params": params or {}}
    else:
        payload = params or {}
    request = urllib.request.Request(
        "http://127.0.0.1:{}{}".format(port, path),
        data=json.dumps(payload).encode(), headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(request, timeout=10) as response:
        value = json.load(response)
    if "error" in value:
        raise RuntimeError(value["error"])
    return value.get("result", value)


def wait_ready(port):
    for _ in range(120):
        try:
            return rpc(port, "get_info")
        except Exception:
            time.sleep(0.25)
    raise RuntimeError("HF17 regtest daemon did not become ready")


def start(binary, data_dir, port, log_path):
    command = [binary, "--regtest", "--xgtx-pq-regtest", "--offline",
               "--keep-fakechain", "--fixed-difficulty", "1", "--data-dir", data_dir,
               "--rpc-bind-ip", "127.0.0.1", "--rpc-bind-port", str(port),
               "--p2p-bind-ip", "127.0.0.1", "--p2p-bind-port", str(port + 1),
               "--zmq-rpc-bind-ip", "127.0.0.1", "--zmq-rpc-bind-port", str(port + 2),
               "--non-interactive", "--disable-dns-checkpoints", "--check-updates", "disabled",
               "--rpc-ssl", "disabled", "--log-level", "1"]
    log = open(log_path, "ab")
    process = subprocess.Popen(command, stdout=log, stderr=subprocess.STDOUT)
    process._xgtx_log = log
    wait_ready(port)
    return process


def stop(process):
    process.terminate()
    try:
        process.wait(timeout=20)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=10)
    process._xgtx_log.close()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("daemon")
    parser.add_argument("--wallet-lifecycle")
    parser.add_argument("--port", type=int, default=49180)
    args = parser.parse_args()
    root = tempfile.mkdtemp(prefix="xgtx-pq-regtest-")
    log_path = os.path.join(root, "daemon.log")
    process = None
    try:
        process = start(args.daemon, root, args.port, log_path)
        rpc(args.port, "generateblocks", {"amount_of_blocks": 4, "reserve_size": 20,
            "wallet_address": ADDRESS, "prev_block": "", "starting_nonce": 0})
        info = rpc(args.port, "hard_fork_info")
        if info.get("version") != 17:
            raise RuntimeError("isolated regtest did not activate HF17: {}".format(info))
        height_before = rpc(args.port, "get_height", path="/get_height")["height"]
        stop(process); process = None
        process = start(args.daemon, root, args.port, log_path)
        height_after = rpc(args.port, "get_height", path="/get_height")["height"]
        if height_after != height_before:
            raise RuntimeError("restart changed height")
        rpc(args.port, "pop_blocks", {"nblocks": 2}, path="/pop_blocks")
        rolled_back = rpc(args.port, "get_height", path="/get_height")["height"]
        if rolled_back != height_before - 2:
            raise RuntimeError("rollback height mismatch")
        rpc(args.port, "generateblocks", {"amount_of_blocks": 3, "reserve_size": 20,
            "wallet_address": ADDRESS, "prev_block": "", "starting_nonce": 0})
        rpc(args.port, "prune_blockchain", {"check": False})
        final_info = rpc(args.port, "hard_fork_info")
        if final_info.get("version") != 17:
            raise RuntimeError("HF17 lost after rollback/prune")
        if args.wallet_lifecycle:
            wallet_path = os.path.join(root, "pq-wallet")
            try:
                subprocess.run([args.wallet_lifecycle, wallet_path,
                    "127.0.0.1:{}".format(args.port)], check=True, timeout=180)
            except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
                print("--- daemon log tail ---", flush=True)
                try:
                    with open(log_path, "r", errors="replace") as daemon_log:
                        print("".join(daemon_log.readlines()[-250:]), flush=True)
                except OSError as error:
                    print("unable to read daemon log: {}".format(error), flush=True)
                raise
        print("PASS: isolated HF17 mine, restart, rollback, remine and prune lifecycle")
    finally:
        if process is not None:
            stop(process)
        if os.environ.get("XGTX_KEEP_PQ_REGTEST") != "1":
            shutil.rmtree(root, ignore_errors=True)


if __name__ == "__main__":
    main()

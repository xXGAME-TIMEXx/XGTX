#!/usr/bin/env python3
"""Exercise HF17 on two real TESTNET daemons, including sync and rollback."""

import argparse
import json
import os
import shutil
import subprocess
import tempfile
import time
import urllib.request

TESTNET_ADDRESS = "9ujeXrjzf7bfeK3KZdCqnYaMwZVFuXemPU8Ubw335rj2FN1CdMiWNyFV3ksEfMFvRp9L9qum5UxkP5rN9aLcPxbH1au4WAB"


def request(port, path, payload):
    req = urllib.request.Request(
        "http://127.0.0.1:{}{}".format(port, path),
        data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=15) as response:
        value = json.load(response)
    if "error" in value:
        raise RuntimeError(value["error"])
    return value.get("result", value)


def rpc(port, method, params=None):
    return request(port, "/json_rpc", {
        "jsonrpc": "2.0", "id": "0", "method": method,
        "params": params or {}})


def endpoint(port, path, params=None):
    return request(port, path, params or {})


def require_ok(result, operation):
    status = result.get("status")
    if status != "OK":
        raise RuntimeError("{} failed: {}".format(operation, result))
    return result


def wait_for(predicate, description, timeout=120):
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        try:
            last = predicate()
            if last:
                return last
        except Exception as error:
            last = error
        time.sleep(0.25)
    raise RuntimeError("timeout waiting for {}: {}".format(description, last))


def start(binary, root, name, rpc_port, p2p_port, peer_port):
    data = os.path.join(root, name)
    os.makedirs(data, exist_ok=True)
    log_path = os.path.join(root, name + ".log")
    command = [
        binary, "--testnet", "--fixed-difficulty", "1",
        "--data-dir", data, "--rpc-bind-ip", "127.0.0.1",
        "--rpc-bind-port", str(rpc_port), "--p2p-bind-ip", "127.0.0.1",
        "--p2p-bind-port", str(p2p_port), "--allow-local-ip", "--no-igd",
        "--hide-my-port", "--add-exclusive-node", "127.0.0.1:{}".format(peer_port),
        "--zmq-rpc-bind-ip", "127.0.0.1", "--zmq-rpc-bind-port", str(rpc_port + 100),
        "--non-interactive", "--disable-dns-checkpoints", "--check-updates", "disabled",
        "--rpc-ssl", "disabled", "--log-level", "1"]
    log = open(log_path, "ab")
    process = subprocess.Popen(command, stdout=log, stderr=subprocess.STDOUT)
    process._xgtx_log = log
    process._xgtx_log_path = log_path
    wait_for(lambda: rpc(rpc_port, "get_info"), name + " RPC")
    return process


def stop(process):
    if process is None:
        return
    process.terminate()
    try:
        process.wait(timeout=20)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=10)
    process._xgtx_log.close()


def height(port):
    return endpoint(port, "/get_height")["height"]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("daemon")
    parser.add_argument("--base-port", type=int, default=49380)
    args = parser.parse_args()
    root = tempfile.mkdtemp(prefix="xgtx-pq-public-testnet-")
    rpc_a, p2p_a = args.base_port, args.base_port + 1
    rpc_b, p2p_b = args.base_port + 10, args.base_port + 11
    node_a = node_b = None
    try:
        node_a = start(args.daemon, root, "node-a", rpc_a, p2p_a, p2p_b)
        node_b = start(args.daemon, root, "node-b", rpc_b, p2p_b, p2p_a)
        wait_for(lambda: rpc(rpc_a, "get_info").get("outgoing_connections_count", 0) > 0,
                 "node-a peer connection")
        wait_for(lambda: rpc(rpc_a, "get_info").get("synchronized") is True,
                 "node-a synchronization")
        wait_for(lambda: rpc(rpc_b, "get_info").get("synchronized") is True,
                 "node-b synchronization")

        require_ok(endpoint(rpc_a, "/start_mining", {
            "miner_address": TESTNET_ADDRESS, "threads_count": 1,
            "do_background_mining": False, "ignore_battery": True}),
            "initial testnet mining")
        wait_for(lambda: height(rpc_a) >= 5, "five testnet blocks", timeout=180)
        require_ok(endpoint(rpc_a, "/stop_mining"), "stop initial testnet mining")

        info_a = rpc(rpc_a, "hard_fork_info")
        if info_a.get("version") != 17:
            raise RuntimeError("node-a did not activate HF17: {}".format(info_a))
        target = height(rpc_a)
        wait_for(lambda: height(rpc_b) == target, "node-b initial sync")
        if rpc(rpc_b, "hard_fork_info").get("version") != 17:
            raise RuntimeError("node-b did not activate HF17")

        stop(node_b); node_b = None
        require_ok(endpoint(rpc_a, "/start_mining", {
            "miner_address": TESTNET_ADDRESS, "threads_count": 1,
            "do_background_mining": False, "ignore_battery": True}),
            "catch-up testnet mining")
        wait_for(lambda: height(rpc_a) >= target + 3, "offline-node catch-up blocks", timeout=180)
        require_ok(endpoint(rpc_a, "/stop_mining"), "stop catch-up testnet mining")
        target = height(rpc_a)
        node_b = start(args.daemon, root, "node-b", rpc_b, p2p_b, p2p_a)
        wait_for(lambda: height(rpc_b) == target, "node-b restart catch-up")

        require_ok(endpoint(rpc_b, "/pop_blocks", {"nblocks": 2}),
                   "two-block rollback")
        if height(rpc_b) != target - 2:
            raise RuntimeError("node-b rollback height mismatch")
        stop(node_b); node_b = None
        node_b = start(args.daemon, root, "node-b", rpc_b, p2p_b, p2p_a)
        wait_for(lambda: height(rpc_b) == target, "node-b rollback recovery")
        if rpc(rpc_b, "hard_fork_info").get("version") != 17:
            raise RuntimeError("node-b lost HF17 after rollback recovery")

        print("PASS: two-node public testnet HF17 mining, sync, restart, rollback and recovery")
    except Exception:
        for name in ("node-a.log", "node-b.log"):
            path = os.path.join(root, name)
            if os.path.exists(path):
                print("--- {} tail ---".format(name))
                with open(path, "r", errors="replace") as log:
                    print("".join(log.readlines()[-150:]))
        raise
    finally:
        stop(node_b)
        stop(node_a)
        if os.environ.get("XGTX_KEEP_PQ_TESTNET") != "1":
            shutil.rmtree(root, ignore_errors=True)


if __name__ == "__main__":
    main()

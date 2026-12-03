# Independent wallet beta-test runbook

This runbook records usability and safety evidence for a **disposable, low-value test wallet**. It is not authorization for real-funds use and does not replace an independent security audit.

## Tester rules

- Use a computer and wallet not previously used by the project operator.
- Download only from the repository or release link supplied in the test request.
- Never send recovery words, passwords, private keys, wallet files, RPC credentials, or interface session links to anyone.
- Keep screenshots free of secrets. If uncertain, do not attach the screenshot.
- Stop immediately if any web page or person asks for recovery words.

## Installation record

Record the Windows version, whether WSL already existed, the downloaded URL, and the installer commit or release identifier. Verify that existing WSL distributions remain available after installation.

Expected results:

1. The installer explains every administrator prompt and required restart.
2. Setup resumes after sign-in when Windows requires a restart.
3. Downloaded archives pass both the pinned outer checksum and their internal checksum lists.
4. Running the installer again repairs program files without overwriting a wallet.

## Fresh wallet test

1. Create a new disposable wallet using a new filename.
2. Set a unique test password locally.
3. Write the recovery words offline; do not photograph or transmit them.
4. Confirm that the wallet keys file exists only in the tester's Linux home.
5. Start the node, wallet service, and local interface using the numbered shortcuts.
6. Wait for node synchronization before relying on balances or history.

Record PASS/FAIL for wallet creation, balance, history, node status, synchronization status, fee preview, final confirmation, broadcast result, and transaction confirmation.

## Recovery test

Do not destroy the original wallet. Close all XGTX processes, then recover the disposable wallet under a **different filename** using the offline recovery words. Confirm that the recovered primary address matches the original and that expected low-value history appears after synchronization.

A successful recovery proves only that this test backup worked. It does not validate treasury or founder custody.

## Failure tests

Perform these without real funds:

| Condition | Required behavior |
| --- | --- |
| Node stopped | Interface clearly reports unavailable/offline and does not claim current data |
| Node not synchronized | Sending or trading is blocked or carries an unmistakable warning |
| Wallet service stopped | Signing/broadcast fails closed without requesting recovery words |
| Insufficient funds | Transaction is rejected before broadcast with a clear message |
| Invalid address | Transaction is rejected before confirmation |
| Duplicate start | Existing services are not silently replaced or exposed publicly |
| Existing wallet filename | Setup refuses to overwrite it |

## Removal test

Run `Uninstall-XGTX.cmd`, type the explicit confirmation, and verify that program files and shortcuts are removed while Ubuntu, wallet files, and user data remain. Reinstall and confirm that no wallet is overwritten.

## Reporting

Use the wallet-test issue form or the installer-generated test report. Report observable facts and exact non-secret error text. A project owner should classify each result as confirmed, failed, not tested, or blocked; blanks are not passes.

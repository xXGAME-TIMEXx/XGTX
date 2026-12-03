# XGTX Windows installer test report

Do **not** include recovery words, passwords, wallet files, private keys, session links, IP addresses, or screenshots containing them.

## Computer

- Windows version:
- New or existing WSL installation:
- Existing Ubuntu distributions before testing:

## Installer

- Downloaded and extracted the ZIP: PASS / FAIL
- `Install-XGTX.cmd` opened: PASS / FAIL
- Administrator prompt appeared: PASS / FAIL
- Restart was requested: YES / NO
- Setup resumed after sign-in if restarted: PASS / FAIL / NOT NEEDED
- Installation or repair completed: PASS / FAIL
- Existing WSL distributions still worked: PASS / FAIL / NOT APPLICABLE

## Disposable wallet

- Created a new disposable wallet: PASS / FAIL
- Recovery words were shown only in the wallet window: PASS / FAIL
- Desktop shortcuts were created: PASS / FAIL
- Node started: PASS / FAIL
- Node synchronized: PASS / FAIL
- Wallet opened: PASS / FAIL
- Local interface opened: PASS / FAIL
- Balance/history display behaved correctly: PASS / FAIL / NOT TESTED
- Fee and confirmation preview appeared before sending: PASS / FAIL / NOT TESTED
- Low-value test send/receive completed: PASS / FAIL / NOT TESTED

## Safety and failure behavior

- Existing wallet was not overwritten: PASS / FAIL / NOT APPLICABLE
- Closing the node produced a clear unavailable/offline state: PASS / FAIL
- No password or recovery words appeared in the installer log: PASS / FAIL
- Uninstaller preserved wallet files and Ubuntu: PASS / FAIL / NOT TESTED

## Problems

Describe exactly what was visible immediately before the problem. Screenshots are welcome only after checking that they contain no secrets.

- Step:
- Expected:
- Actual:
- Error text:

## Result

- Overall: PASS / FAIL
- Would a new user understand what to do next: YES / NO
- Notes:

# AuthThrottle-Check

Checks whether a login or password-reset endpoint enforces rate limiting / lockout after
repeated failed attempts (OWASP A07: Identification and Authentication Failures).

> Use only on an application you own or are authorised to test, with your OWN test account.
> It sends a bounded number of requests (max 30) using one deliberately wrong password you
> choose — never a guessed or real victim's password. `--i-have-authorization` is required.

## Try it (local demo)
```bash
python3 samples/demo_login_server.py 9090 vulnerable &
# edit samples/config.example.json: url -> http://127.0.0.1:9090/login, allowed_hosts -> ["127.0.0.1"]
python3 -m auththrottle_check --config samples/config.example.json --i-have-authorization
```
Run the same against `protected` instead of `vulnerable` to see a "throttled" verdict.

## How it decides
| Server behaviour across the attempt budget | Verdict |
|---|---|
| Ever returns HTTP 429, or 403 after the first try | **throttled** (good) |
| Keeps accepting attempts with no pushback | **not_throttled** (report this) |
| Network errors throughout | **inconclusive** |

## CI mode
```bash
python3 -m auththrottle_check --config config.json --i-have-authorization --fail-on-not-throttled
```

## Tests
`python3 -m unittest discover -s tests -v` (7 tests, including live local servers for both profiles).

# Operations and Release Hardening

This document separates source-level readiness from deployment validation. Passing unit tests does not establish that every module is accurate on arbitrary production targets.

## Changes in this hardening pass

- API responses now carry an `X-Request-ID` (a caller-supplied safe ID is preserved; malformed values are replaced).
- API responses receive `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, and `Cache-Control: no-store`.
- The desktop console response receives a restrictive Content Security Policy. If the UI adds a new external asset origin, update the policy deliberately rather than disabling it.
- API request method, path, status, request ID, and elapsed time are logged. Request bodies, authorization headers, and bearer tokens are not logged.
- Unexpected scan exceptions are recorded in server logs; API job records return a generic error instead of exposing exception text.
- Regression tests cover response headers and request-ID validation.

## Recommended production deployment

1. Keep the API bound to loopback unless remote access is explicitly needed.
2. For remote access, use HTTPS through a maintained reverse proxy and set a long, random `FAEDRA_API_TOKEN` in the process environment or secret manager.
3. Restrict `FAEDRA_ALLOWED_ORIGINS` to the exact client origins. Do not use wildcard origins.
4. Run the container as its non-root `faedra` user and mount only the required persistent `data/` directory.
5. Back up scan history and threat-feed data; define retention and deletion periods.
6. Set `FAEDRA_LOG_LEVEL=INFO` normally; use `DEBUG` only during controlled troubleshooting.
7. Review request audit logs before sharing scan reports. They can contain target URLs and operational metadata.
8. Do not expose the API directly to the public internet. Do not treat the safe-mode flag as a substitute for written authorization and scope.

## Release gates still requiring real environments

- Build and launch Flutter clients on Windows, Linux, macOS, and Android; validate iOS on macOS/Xcode.
- Test API authentication and TLS behind the actual reverse proxy.
- Test backup/restore, retention, log rotation, and interrupted-job recovery on persistent storage.
- Run end-to-end tests against a controlled lab with written authorization.
- Validate DNS, redirect, IPv4/IPv6, proxy, and timeout behavior in the deployment network.
- Perform an independent security review before public or multi-user deployment.

## Evidence policy

A finding should retain the observation, timestamp, affected asset, test context, and reproducibility notes. Distinguish confirmed observations from inferred risk and informational output. Synthetic benchmark scores are not real-world detection accuracy.

## External process and scope-input safeguards

External tools are invoked with argument arrays (never through a shell). Their output streams are continuously drained while only a configured-size prefix is retained in memory. Invalid argument vectors, non-positive/non-finite timeouts, and negative/non-integer output limits are rejected. On POSIX systems, timeout or cancellation terminates the process group to reduce the risk of orphaned child processes. Scope allow/deny entries must be string lists; host entries cannot contain URL paths or explicit ports, and malformed domain patterns are rejected at load time.

# Step-Up Re-Authentication (ReAuth)

**Step-Up Re-Authentication** requires users to provide fresh proof of identity (a password out of the box, or any custom verifier such as PIN, TOTP or WebAuthn) before performing high-risk actions (e.g., executing financial transfers, exporting sensitive medical data, deleting resources, or modifying role permissions).

---

## 1. How ReAuth Works

```
  Client (Browser / App)                       Server (Django API)
     │                                                │
     │ 1. DELETE /api/tickets/123/                    │
     ├───────────────────────────────────────────────►│ Gated by RequireReAuth
     │                                                │
     │ 2. 403 {"reauth_required": true}               │
     │◄───────────────────────────────────────────────┤ Client detects reauth prompt
     │                                                │
     │ 3. POST /api/auth/reauth/ {password: "..."}    │
     ├───────────────────────────────────────────────►│ Verifies credentials
     │                                                │ Issues a token (TTL: 300s)        
     │ 4. 200 {"reauth_token": "abc…", "ttl": 300}    │
     │◄───────────────────────────────────────────────┤
     │                                                │
     │ 5. DELETE /api/tickets/123/                    │
     │    Header: X-ReAuth-Token: abc123xyz           │
     ├───────────────────────────────────────────────►│ Validates & burns token
     │                                                │
     │ 6. 204 No Content                              │
     │◄───────────────────────────────────────────────┤ Action executed successfully
```

---

## 2. Enabling ReAuth in Settings

Enable the ReAuth module and configure the token TTL (in seconds) in `settings.py`:

```python
# settings.py
SCOPED_ACCESS = {
    ...
    "REAUTH": {
        "ENABLED": True,
        "TTL": 300,  # 5 minutes
        "RATE": "5/minute",  # Per authenticated user
    }
}
```

!!! danger "`RequireReAuth` is a no-op while `ENABLED` is `False`"
    `ENABLED` defaults to `False`, and while it is `False` every `RequireReAuth` gate lets requests through. Set it to `True` in every environment where the gates must hold, production first.

### Endpoint contract

| Request / response | Body |
|---|---|
| `POST /auth/reauth/` (authenticated) | `{"password": "..."}`, or `{"verifier": "<name>", ...credentials}` |
| `200 OK` | `{"reauth_token": "<token>", "ttl": 300}` |
| `400 Bad Request` | `{"detail": "Invalid credentials."}` (also returned for an unknown verifier) |
| `403` from a gated view | `{"detail": "Re-authentication required for this action.", "reauth_required": true}` |

The client sends the token in the `X-ReAuth-Token` header of the gated request. In the default `single_use` mode, a token is consumed by its first use, even if the view then fails.

### Window mode: one proof for a series of actions

Asking for a proof before every action of a series (granting three roles in a row, for instance) wears users down. `"MODE": "window"` lets one token cover every gated action of the same user until it expires:

```python
SCOPED_ACCESS = {
    ...
    "REAUTH": {"ENABLED": True, "TTL": 600, "MODE": "window"},
}
```

- The window is counted from the proof and is **never extended by use**: an active session still has to prove itself again every `TTL` seconds.
- Invalidation closes it at once: call `ReAuthService.invalidate_all_for_user(user)` on logout and on session revocation (credential changes already do).
- The client keeps the token in memory for the window and drops it on the next `reauth_required`.
- Keep `TTL` short: anyone at an unlocked screen inherits the window.

`ReAuthView` applies this dedicated throttle automatically. Add an independent
source-IP limit at the reverse proxy or API gateway as defense in depth.

---

## 3. Protecting Endpoints with `RequireReAuth`

Attach `RequireReAuth` to any DRF view or specific action:

```python
from scoped_access.drf import RequireReAuth

class OrganizationBillingViewSet(viewsets.ModelViewSet):
    permission_classes = [IsAuthenticated, RequireReAuth]
```

Or for a specific action in a ViewSet:

```python
class TicketViewSet(ModelViewSet):
    def get_permissions(self):
        permissions = super().get_permissions()
        if self.action in ("destroy", "export_phi"):
            permissions.append(RequireReAuth())
        return permissions
```

### Irreversible actions: `RequireFreshReAuth`

Some actions cannot be undone (ending an employment, cancelling a departure, deleting an account). `RequireFreshReAuth` accepts only a token that was **never used before**, so even in window mode such an action asks for a proof of its own. The fresh token then keeps covering ordinary actions until it expires. In `single_use` mode it behaves exactly like `RequireReAuth`.

```python
from scoped_access.drf import RequireFreshReAuth

class StaffViewSet(ModelViewSet):
    def get_permissions(self):
        permissions = super().get_permissions()
        if self.action == "terminate":
            permissions.append(RequireFreshReAuth())
        return permissions
```

!!! important
    **Superusers Are NOT Exempt**: Superusers must also provide a valid ReAuth token when accessing views protected by `RequireReAuth`.

---

## 4. Custom Verifiers (PIN, TOTP, WebAuthn)

Django Scoped Access ships with a built-in `password` verifier and provides a pluggable verifier registry for multi-factor authentication (MFA).

### Creating a Custom Verifier

Implement the `verify(self, user, **credentials) -> bool` protocol and register it:

```python
# myapp/verifiers.py
from scoped_access import register_verifier

class TotpVerifier:
    name = "totp"

    def verify(self, user, *, code: str | None = None, **kwargs) -> bool:
        if not code:
            return False
        return user.totp_device.verify_token(code)  # your TOTP library here
```

Register it once at startup, typically in `AppConfig.ready()`:

```python
# myapp/apps.py
class MyAppConfig(AppConfig):
    name = "myapp"

    def ready(self):
        from scoped_access import register_verifier
        from myapp.verifiers import TotpVerifier

        register_verifier(TotpVerifier())
```

A verifier must return `False` (never raise) on missing or wrong credentials, and must compare secrets in constant time.

### Requesting a Token with a Custom Verifier

```bash
curl -X POST https://api.example.com/api/auth/reauth/ \
  -H "Authorization: Bearer <jwt_token>" \
  -H "Content-Type: application/json" \
  -d '{"verifier": "totp", "code": "123456"}'
```

---

## 5. Security & Invalidation Guarantees

- **Single-Use**: Tokens are burned upon first successful consumption or upon expiration.
- **Foreign-Principal Miss**: Presenting token $T$ minted for User A while authenticating as User B fails closed without burning User A's token.
- **Signals**: `reauth_issued`, `reauth_consumed` and `reauth_failed` fire with the `user` (never the token value), for audit and alerting.
- **Automatic Invalidation on Password Change**: A committed password change invalidates outstanding proofs across workers. Issuance verifies the persisted user under a row lock. Consumption checks a keyed fingerprint of the current password hash on the write database, including during delivery of the post-commit cache invalidation. Rolling back a password change preserves previously valid proofs. After upgrading, tokens issued by an older worker lack this fingerprint and require a new proof on updated workers. Complete the rollout across all workers to enforce the guarantee everywhere.
- **Distributed Cache Backend**: In production, ensure `django.core.cache` uses a shared cache backend (for example Redis or Memcached) across all application servers.

!!! warning
    In Kubernetes, ECS, or any multi-worker deployment, do **not** use `LocMemCache` or `DummyCache` for ReAuth. `LocMemCache` is local to each process/pod: a token issued by pod A may be rejected by pod B, and password-change invalidation may not reach every pod. When `REAUTH.ENABLED=True`, Django Scoped Access emits system check `scoped_access.W001` if the default cache is process-local.

```python
# settings.py
CACHES = {
    "default": {
        "BACKEND": "django.core.cache.backends.redis.RedisCache",
        "LOCATION": "redis://redis:6379/1",
    }
}
```

Single-use consumption and the first use of a window token elect exactly one winner under concurrent requests. Redis backends use `GETDEL` (with an atomic Lua fallback for Redis versions before 6.2). Other Django cache backends use `cache.add()` as an atomic consumption claim before deleting the token or freshness state. Custom cache backends must therefore honor Django's atomic add-if-absent contract.

Window tokens issued before the freshness-state fix cannot satisfy `RequireFreshReAuth`; obtain a new proof. Losing the freshness state, for example to cache eviction, likewise requires a new proof for fresh-only actions. During an upgrade, old and new workers must not handle window tokens concurrently: old workers do not update the new freshness state. Coordinate the deployment or temporarily disable the affected actions until every worker has been upgraded.

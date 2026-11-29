"""ReAuth token service (SPEC §7): cache-backed, TTL-limited, single-use or window mode.

Tokens carry their logical expiry so effectiveness can be evaluated against
an explicit clock (`at`) — same read-time principle as assignments. The cache
timeout is a physical backstop, not the source of truth.
"""

from __future__ import annotations

import secrets
from datetime import timedelta

from django.contrib.auth import get_user_model
from django.core.cache import cache
from django.db import router, transaction
from django.utils import timezone
from django.utils.crypto import constant_time_compare, salted_hmac

from .. import signals
from ..conf import get_config
from . import atomic, verifiers

TOKEN_PREFIX = "scoped_access:reauth:"
GENERATION_PREFIX = "scoped_access:reauth:generation:"
LEGACY_USER_INDEX_PREFIX = "scoped_access:reauth:user:"
USED_PREFIX = "scoped_access:reauth:used:"
FRESH_PREFIX = "scoped_access:reauth:fresh:"


def _principals():
    model = get_user_model()
    return model._base_manager.using(router.db_for_write(model))


def _credential_tag(encoded_password):
    return salted_hmac("scoped_access.reauth.credential", encoded_password, algorithm="sha256").hexdigest()


class ReAuthService:
    @staticmethod
    def _generation(user) -> str:
        """Return a stable random generation, initialized atomically.

        A random value makes a partially evicted cache fail closed: recreating
        a missing generation cannot accidentally match an old token.
        """
        key = f"{GENERATION_PREFIX}{user.pk}"
        generation = cache.get(key)
        if generation is not None:
            return str(generation)

        candidate = secrets.token_urlsafe(16)
        if cache.add(key, candidate, timeout=None):
            return candidate

        # Another worker initialized it between get() and add(). If that
        # value was immediately evicted too, returning a fresh, unstored
        # candidate is safe: any token carrying it will be rejected later.
        return str(cache.get(key) or secrets.token_urlsafe(16))

    @classmethod
    def issue(cls, user, *, verifier: str = "password", at=None, **credentials) -> str | None:
        """Verify the proof and mint a token; None on failure."""
        if not user.is_active:
            signals.reauth_failed.send(sender=cls, user=user)
            return None
        verifier_inst = verifiers.get(verifier)
        generation = cls._generation(user)
        principals = _principals()
        # Serialize verification with password saves, including Django's
        # automatic hash upgrade. A request may carry an older user instance.
        with transaction.atomic(using=principals.db):
            principal = principals.select_for_update().filter(pk=user.pk).first()
            verified = (
                principal and principal.is_active and verifier_inst and verifier_inst.verify(principal, **credentials)
            )
            if verified:
                credential_tag = _credential_tag(principal.password)
        if not verified:
            signals.reauth_failed.send(sender=cls, user=user)
            return None

        ttl = int(get_config().reauth["TTL"])
        issued_at = at or timezone.now()
        token = secrets.token_urlsafe(32)
        if get_config().reauth.get("MODE", "single_use") == "window":
            # Absence means freshness cannot be established, including after
            # eviction or when a token was issued by an older deployment.
            cache.set(f"{FRESH_PREFIX}{token}", True, timeout=ttl * 2)
        cache.set(
            f"{TOKEN_PREFIX}{token}",
            {
                "user_id": str(user.pk),
                "generation": generation,
                "credential_tag": credential_tag,
                "expires": (issued_at + timedelta(seconds=ttl)).isoformat(),
            },
            timeout=ttl * 2,  # physical backstop; logical expiry checked in consume()
        )
        signals.reauth_issued.send(sender=cls, user=user)
        return token

    @classmethod
    def _still_valid(cls, data, user, at) -> bool:
        if data["user_id"] != str(user.pk):
            return False
        now = at or timezone.now()
        if now >= timezone.datetime.fromisoformat(data["expires"]):
            return False
        if data.get("generation") != cls._generation(user):
            return False
        # Check authoritative state even between database commit and delivery
        # of the cache invalidation callback. Legacy tokens lack this binding.
        password = _principals().filter(pk=user.pk).values_list("password", flat=True).first()
        return password is not None and constant_time_compare(
            data.get("credential_tag", ""), _credential_tag(password)
        )

    @classmethod
    def consume(cls, token: str | None, user, at=None, *, fresh: bool = False) -> bool:
        """Verify a token for one protected action (SPEC §7.7).

        single_use: atomic check-and-delete, every consumption is fresh.
        window: the token keeps verifying until its expiry; ``fresh`` accepts
        it only if never consumed before, and elects that consumer atomically.
        A foreign-principal miss never burns the token (SPEC §12.1.1).
        """
        if not token or not user.is_active:
            if token:
                signals.reauth_failed.send(sender=cls, user=user)
            return False
        key = f"{TOKEN_PREFIX}{token}"
        data = cache.get(key)
        if data is None:
            signals.reauth_failed.send(sender=cls, user=user)
            return False
        if data["user_id"] != str(user.pk):
            signals.reauth_failed.send(sender=cls, user=user)
            return False

        ttl = int(get_config().reauth["TTL"])
        if get_config().reauth.get("MODE", "single_use") == "window":
            return cls._consume_in_window(token, data, user, at, fresh=fresh, ttl=ttl)
        data = atomic.atomic_pop(key, data, token=token, timeout=ttl * 2)
        if data is None:
            signals.reauth_failed.send(sender=cls, user=user)
            return False

        # Revalidate the atomically retrieved payload. The token key is
        # immutable, but this keeps custom cache adapters fail-closed.
        if not cls._still_valid(data, user, at):
            signals.reauth_failed.send(sender=cls, user=user)
            return False
        signals.reauth_consumed.send(sender=cls, user=user)
        return True

    @classmethod
    def _consume_in_window(cls, token: str, data, user, at, *, fresh: bool, ttl: int) -> bool:
        # Validity first: an expired or invalidated token never marks itself used.
        if not cls._still_valid(data, user, at):
            signals.reauth_failed.send(sender=cls, user=user)
            return False
        # Remove the positive proof of freshness on every successful use.
        # Missing state is never recreated, so eviction cannot restore it.
        first_use = atomic.atomic_pop(f"{FRESH_PREFIX}{token}", True, token=f"window:{token}", timeout=ttl * 2)
        if fresh and not first_use:
            signals.reauth_failed.send(sender=cls, user=user)
            return False
        signals.reauth_consumed.send(sender=cls, user=user)
        return True

    @classmethod
    def invalidate_all_for_user(cls, user) -> None:
        """Invalidate every token without racing concurrent token issuance."""
        generation_key = f"{GENERATION_PREFIX}{user.pk}"
        cache.set(generation_key, secrets.token_urlsafe(16), timeout=None)

        # Clean up indexes written by versions prior to generation-based
        # invalidation. New tokens are never appended to this list.
        legacy_index_key = f"{LEGACY_USER_INDEX_PREFIX}{user.pk}"
        for token in cache.get(legacy_index_key) or []:
            cache.delete(f"{TOKEN_PREFIX}{token}")
        cache.delete(legacy_index_key)

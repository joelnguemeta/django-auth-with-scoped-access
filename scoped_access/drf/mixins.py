"""QuerySet scoping and write guard for DRF viewsets (SPEC §4.3, §5)."""

from __future__ import annotations

import contextlib
import copy
import warnings

from django.core.exceptions import FieldDoesNotExist, ImproperlyConfigured
from rest_framework.exceptions import PermissionDenied
from rest_framework.permissions import AND, NOT, OR, OperandHolder, SingleOperandHolder

from .. import engine


def _get_view_permissions(view) -> list | tuple:
    """Safely return permission instances or classes configured on the view.

    Honors dynamic ``get_permissions()`` when implemented, otherwise using
    static ``permission_classes``. Includes a re-entrancy guard to prevent
    infinite recursion if ``get_permissions()`` invokes ``get_queryset()``.
    Permission discovery never calls ``has_permission`` or ``has_object_permission``.
    """
    if getattr(view, "_discovering_scoped_permissions", False):
        return getattr(view, "permission_classes", ())

    if hasattr(view, "get_permissions") and callable(view.get_permissions):
        view._discovering_scoped_permissions = True
        try:
            return view.get_permissions()
        finally:
            view._discovering_scoped_permissions = False

    return getattr(view, "permission_classes", ())


def _scoped_permission_leaves(permission):
    """Discover AND leaves without executing permission checks or step-up."""
    from .permissions import ScopedModelPermission

    if isinstance(permission, (type, OperandHolder, SingleOperandHolder)):
        permission = permission()
    if isinstance(permission, ScopedModelPermission):
        return [permission]
    if isinstance(permission, (AND, OR, NOT)):
        leaves = _scoped_permission_leaves(permission.op1)
        if isinstance(permission, (AND, OR)):
            leaves += _scoped_permission_leaves(permission.op2)
        if leaves and not isinstance(permission, AND):
            raise ImproperlyConfigured(
                "ScopedModelPermission supports AND (&) composition only in scoped mixins; "
                "OR (|) and NOT (~) require an explicit custom scope policy."
            )
        return leaves
    return []


def _required_scoped_permissions(request, view, model) -> tuple[str, ...]:
    """Return method permissions when the ViewSet uses ScopedModelPermission.

    Inspects permission instances (including dynamic permissions and custom
    ``perms_map`` configurations) from ``get_permissions()`` or ``permission_classes``.
    Results are cached on the view instance per (method, model) for the request.
    """
    if request is None:
        return ()
    if getattr(view, "_discovering_scoped_permissions", False):
        raise ImproperlyConfigured("Scoped permissions cannot be resolved during permission discovery.")

    cache = getattr(view, "_required_scoped_permissions_cache", None)
    if cache is None:
        cache = {}
        with contextlib.suppress(AttributeError, TypeError):
            view._required_scoped_permissions_cache = cache

    cache_key = (getattr(request, "method", None), model)
    if cache_key in cache:
        return cache[cache_key]

    permissions = _get_view_permissions(view)
    required: list[str] = []
    for permission in permissions:
        for leaf in _scoped_permission_leaves(permission):
            required.extend(leaf.get_required_permissions(request.method, model))

    result = tuple(dict.fromkeys(required))
    cache[cache_key] = result
    return result


class ScopeQuerySetMixin:
    """Filters collection responses to the caller's scope, at the database level.

    When paired with ``ScopedModelPermission``, only assignments containing
    the HTTP method's permission contribute to the filtered queryset.

    Add as FIRST parent of a ViewSet whose model is registered in the
    resource registry (or is itself a hierarchy node model)::

        class PatientViewSet(ScopeQuerySetMixin, ModelViewSet):
            ...

    Detail routes are intentionally NOT filtered here: they go through
    ScopeObjectPermission, which distinguishes 403 (out of scope) from 404.
    Set ``scope_filter_all_actions = True`` to hide out-of-scope objects
    entirely (404 instead of 403).
    """

    scope_filter_all_actions = False

    def get_queryset(self):
        if getattr(self, "_discovering_scoped_permissions", False):
            # Dynamic permissions may inspect the model via get_queryset().
            # Do not expose rows or cache provisional static permissions while
            # their actual policy is still being constructed.
            return super().get_queryset().none()
        self._warn_if_detail_routes_are_unprotected()
        qs = super().get_queryset()
        action = getattr(self, "action", None)
        detail = getattr(self, "detail", None)
        if detail is None and action:
            # Direct as_view() mappings may omit the router's detail flag.
            detail = getattr(getattr(type(self), action, None), "detail", None)
        if not (self.scope_filter_all_actions or action == "list" or detail is False):
            return qs
        permissions = _required_scoped_permissions(self.request, self, qs.model)
        if permissions:
            filters = engine.scope_filter_q(self.request.user, qs.model, permission=permissions[0])
            for permission in permissions[1:]:
                filters &= engine.scope_filter_q(self.request.user, qs.model, permission=permission)
        else:
            filters = engine.scope_filter_q(self.request.user, qs.model)
        return qs.filter(filters).distinct()

    def _warn_if_detail_routes_are_unprotected(self) -> None:
        """Warn when detail routes have neither filtering nor a scope gate."""
        if self.scope_filter_all_actions:
            return

        # Import lazily to keep the mixins module independent from the
        # permissions module during package initialization.
        from .permissions import ScopedModelPermission, ScopeObjectPermission

        permissions = list(getattr(self, "permission_classes", ()))
        permissions.extend(_get_view_permissions(self))
        for permission in permissions:
            if _scoped_permission_leaves(permission):
                return
            cls = permission if isinstance(permission, type) else type(permission)
            if isinstance(cls, type) and issubclass(cls, (ScopedModelPermission, ScopeObjectPermission)):
                return

        warnings.warn(
            f"{type(self).__name__} uses ScopeQuerySetMixin without ScopeObjectPermission; "
            "detail routes may expose out-of-scope objects. Add ScopeObjectPermission or set "
            "scope_filter_all_actions = True.",
            RuntimeWarning,
            stacklevel=2,
        )


def _apply_payload(serializer):
    """The instance as it would be persisted: a copy of the current one (or
    a blank model) with the validated concrete fields applied. M2M and
    reverse relations are skipped — they cannot anchor a resource. Relations
    written as nested payloads (dicts) resolve to no anchor, hence deny:
    handle those serializers manually.
    """
    model = serializer.Meta.model
    candidate = copy.copy(serializer.instance) if serializer.instance is not None else model()
    for name, value in serializer.validated_data.items():
        try:
            field = model._meta.get_field(name)
        except FieldDoesNotExist:
            continue
        if field.many_to_many or field.one_to_many:
            continue
        setattr(candidate, name, value)
    return candidate


class ScopeWriteGuardMixin:
    """Write guard (SPEC §5): the object as it would be persisted — target
    anchor on create, the NEW anchor when a write moves the object — must
    fall inside the caller's scope, else 403.

    Complements ScopeObjectPermission, which only sees the object as stored:
    without this mixin a caller could create into, or move an object to, a
    scope they do not cover.

        class PatientViewSet(ScopeWriteGuardMixin, ScopeQuerySetMixin, ModelViewSet):
            ...
    """

    def perform_create(self, serializer):
        self._assert_target_scope(serializer)
        super().perform_create(serializer)

    def perform_update(self, serializer):
        self._assert_target_scope(serializer)
        super().perform_update(serializer)

    def _assert_target_scope(self, serializer) -> None:
        candidate = _apply_payload(serializer)
        permissions = _required_scoped_permissions(self.request, self, serializer.Meta.model)
        allowed = (
            all(engine.has_perm(self.request.user, permission, candidate) for permission in permissions)
            if permissions
            else engine.user_covers(self.request.user, candidate)
        )
        if not allowed:
            raise PermissionDenied({"detail": "Target scope is outside your scope."})

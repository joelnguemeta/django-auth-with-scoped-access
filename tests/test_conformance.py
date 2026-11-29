"""Conformance adapter (SPEC §12) for the Django reference implementation.

Loads each `conformance/cases/*.json`, materializes it onto the generic
testapp models, freezes the clock at the case's `now`, and runs every check
against the engine's public API.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta
from pathlib import Path

import pytest
from django.contrib.auth import get_user_model
from django.contrib.auth.models import Permission
from django.contrib.contenttypes.models import ContentType
from django.core.cache import cache
from django.db import IntegrityError, transaction

from scoped_access import RoleService, engine, signals
from scoped_access.models import Role, ScopeAssignment
from scoped_access.mutations import managed_assignment_mutation
from scoped_access.reauth import ReAuthService
from scoped_access.registry import resources
from tests.testapp.models import GlobalThing, Node, Resource

CASES_DIR = Path(__file__).resolve().parent.parent / "conformance" / "cases"
CASE_PATHS = sorted(CASES_DIR.glob("*.json"))


def _dt(value: str | None) -> datetime | None:
    return datetime.fromisoformat(value.replace("Z", "+00:00")) if value else None


def _perm(label: str) -> Permission:
    """Materialize an opaque '<app>.<codename>' permission string."""
    app_label, codename = label.split(".", 1)
    ct, _ = ContentType.objects.get_or_create(app_label=app_label, model="conformanceobj")
    perm, _ = Permission.objects.get_or_create(content_type=ct, codename=codename, defaults={"name": label})
    return perm


class Fixture:
    """A materialized conformance case."""

    def __init__(self, case: dict):
        self.now = _dt(case["now"])
        self.nodes: dict[str, Node] = {}
        self.roles: dict[str, Role] = {}
        self.users: dict[str, object] = {}
        self.resources: dict[str, object] = {}
        user_model = get_user_model()
        fixture_admin = user_model.objects.create(username="__conformance_admin__", is_superuser=True)

        for spec in case["nodes"]:
            self.nodes[spec["id"]] = Node.objects.create(
                slug=spec["id"],
                level=spec["level"],
            )

        # Resolve links after allocating every node, including forward references.
        for spec in case["nodes"]:
            if spec.get("parent"):
                node = self.nodes[spec["id"]]
                node.parent = self.nodes[spec["parent"]]
                node.save(update_fields=["parent"])

        for spec in case["roles"]:
            fields = {"name": spec["id"]}
            if spec.get("owner"):
                owner = self.nodes[spec["owner"]]
                fields.update(owner=owner, owner_level=owner.level)
            role = RoleService.create(by=fixture_admin, **fields)
            for label in spec["permissions"]:
                role.grant_permissions(_perm(label), by=fixture_admin)
            self.roles[spec["id"]] = role

        for spec in case["principals"]:
            user = user_model.objects.create(
                username=spec["id"],
                is_active=spec["active"],
                is_superuser=spec["superuser"],
            )
            if spec.get("password"):
                user.set_password(spec["password"])
                user.save()
            self.users[spec["id"]] = user
            for a in spec["assignments"]:
                node = self.nodes[a["node"]] if a.get("node") else None
                with managed_assignment_mutation():
                    ScopeAssignment.objects.create(
                        user=user,
                        role=self.roles[a["role"]],
                        level=a.get("level"),
                        scope_ct=ContentType.objects.get_for_model(Node) if node else None,
                        scope_id=str(node.pk) if node else None,
                        status=a["status"],
                        valid_from=_dt(a.get("valid_from")),
                        valid_until=_dt(a.get("valid_until")),
                    )

        for spec in case["resources"]:
            if spec.get("anchor"):
                self.resources[spec["id"]] = Resource.objects.create(
                    slug=spec["id"], anchor=self.nodes[spec["anchor"]]
                )
            elif spec.get("registered"):
                # Registered but unresolvable anchor: SPEC §4.1 deny case.
                self.resources[spec["id"]] = Resource.objects.create(slug=spec["id"], anchor=None)
            else:
                # Fixture "anchor: null" means *global*: an unregistered model.
                self.resources[spec["id"]] = GlobalThing.objects.create(slug=spec["id"])


def _run_check(fx: Fixture, chk: dict):
    """Returns the observed value, in the same shape as the check's `expect`."""
    kind = chk["type"]
    if kind == "perm":
        obj = fx.resources[chk["resource"]] if chk.get("resource") else None
        return engine.has_perm(fx.users[chk["principal"]], chk["permission"], obj, at=fx.now)
    if kind == "accessible_nodes":
        qs = engine.accessible_nodes(fx.users[chk["principal"]], chk["level"], at=fx.now)
        return sorted(qs.values_list("slug", flat=True))
    if kind == "resource_visible":
        obj = fx.resources[chk["resource"]]
        if isinstance(obj, GlobalThing):
            return True
        visible = engine.visible_resources(fx.users[chk["principal"]], Resource, at=fx.now)
        return visible.filter(pk=obj.pk).exists()
    if kind == "role_visible":
        return engine.role_visible(fx.users[chk["principal"]], fx.roles[chk["role"]], at=fx.now)
    if kind == "role_assignable":
        node = fx.nodes[chk["node"]] if chk.get("node") else None
        return engine.role_assignable(fx.roles[chk["role"]], chk.get("level"), node)
    if kind == "can_grant_permission":
        return engine.can_grant_permission(fx.users[chk["actor"]], fx.roles[chk["role"]], chk["permission"], at=fx.now)
    if kind == "write_guard":
        return engine.user_covers(fx.users[chk["principal"]], fx.resources[chk["resource"]], at=fx.now)
    if kind == "access_summary":
        summary = engine.access_summary(fx.users[chk["principal"]], at=fx.now)
        return {
            "permissions": summary["permissions"],
            "assignments": sorted(
                (
                    {
                        "role": a["role"].name,
                        "level": a["level"],
                        "scope": a["scope"].slug if a["scope"] else None,
                    }
                    for a in summary["assignments"]
                ),
                key=lambda a: (a["role"], str(a["scope"])),
            ),
        }
    raise NotImplementedError(f"Unknown check type: {kind}")


def _run_reauth_script(fx: Fixture, spec: dict) -> list[str]:
    """Executes a SPEC §12.1.1 script; returns failure descriptions."""
    failures, tokens, clock = [], {}, fx.now
    for i, step in enumerate(spec["script"]):
        op = step["op"]
        if op == "advance":
            clock += timedelta(seconds=step["seconds"])
            continue
        user = fx.users[step["principal"]]
        if op == "change_password":
            user.set_password(step["password"])
            user.save(update_fields=["password"])
            continue
        if op == "invalidate_all":
            ReAuthService.invalidate_all_for_user(user)
            continue
        if op == "lose_freshness_state":
            from scoped_access.reauth.service import FRESH_PREFIX, USED_PREFIX

            ref = step["token"]
            token = tokens.get(ref[1:]) if ref.startswith("$") else ref
            cache.delete(f"{FRESH_PREFIX}{token}")
            cache.delete(f"{USED_PREFIX}{token}")  # old-format marker during regression tests
            continue
        if op == "issue":
            kwargs = {}
            if "password" in step:
                kwargs["password"] = step["password"]
            if "verifier" in step:
                kwargs["verifier"] = step["verifier"]
            token = ReAuthService.issue(user, at=clock, **kwargs)
            if step.get("save_as"):
                tokens[step["save_as"]] = token
            got = token is not None
        elif op == "consume":
            ref = step["token"]
            token = tokens.get(ref[1:]) if ref.startswith("$") else ref
            got = ReAuthService.consume(token, user, at=clock, fresh=step.get("fresh", False))
        else:
            raise NotImplementedError(f"Unknown reauth op: {op}")
        if got != step["expect"]:
            failures.append(f"  reauth step[{i}] {step} → got {got}")
    return failures


def _run_lifecycle_script(fx: Fixture, spec: dict) -> list[str]:
    """Observe actual lifecycle events and map their payloads to fixture IDs."""
    failures, assignments, events = [], {}, []
    users = {user.pk: name for name, user in fx.users.items()}
    roles = {role.pk: name for name, role in fx.roles.items()}
    nodes = {str(node.pk): name for name, node in fx.nodes.items()}
    event_signals = {
        "assignment.granted": signals.assignment_granted,
        "assignment.suspended": signals.assignment_suspended,
        "assignment.reactivated": signals.assignment_reactivated,
        "assignment.revoked": signals.assignment_revoked,
    }

    def receiver(event_type):
        def record(sender, assignment, actor, **kwargs):
            payload = {
                "type": event_type,
                "actor": users.get(actor.pk) if actor is not None else None,
                "assignment_pk": assignment.pk,
                "principal": users.get(assignment.user_id),
                "role": roles.get(assignment.role_id),
                "level": assignment.level,
                "node": nodes.get(str(assignment.scope_id)) if assignment.scope_id is not None else None,
                "status": assignment.status,
            }
            if event_type != "assignment.granted":
                payload["reason"] = kwargs.get("reason")
            events.append(payload)

        return record

    receivers = {name: receiver(name) for name in event_signals}
    for name, signal in event_signals.items():
        signal.connect(receivers[name], weak=False)
    try:
        for index, step in enumerate(spec["script"]):
            events.clear()
            actor = fx.users[step["actor"]]
            op = step["op"]
            result = "success"
            try:
                with transaction.atomic():
                    if op == "grant":
                        assignment = ScopeAssignment.objects.grant(
                            user=fx.users[step["principal"]],
                            role=fx.roles[step["role"]],
                            by=actor,
                            level=step.get("level"),
                            scope=fx.nodes[step["node"]] if step.get("node") else None,
                        )
                        if step.get("save_as"):
                            if any(old.pk == assignment.pk for old in assignments.values()):
                                failures.append(f"  lifecycle step[{index}]: grant reused a previous assignment")
                            assignments[step["save_as"]] = assignment
                    elif op in {"suspend", "reactivate", "revoke"}:
                        ref = step["assignment"]
                        assignment = assignments[ref.removeprefix("$")]
                        getattr(assignment, op)(by=actor, reason=step.get("reason", ""))
                    else:
                        raise NotImplementedError(f"Unknown lifecycle op: {op}")
            except IntegrityError:
                if op != "grant":
                    raise
                node = fx.nodes[step["node"]] if step.get("node") else None
                duplicate = ScopeAssignment.objects.filter(
                    user=fx.users[step["principal"]],
                    role=fx.roles[step["role"]],
                    level=step.get("level"),
                    scope_ct=ContentType.objects.get_for_model(node) if node else None,
                    scope_id=str(node.pk) if node else None,
                ).exclude(status="REVOKED")
                if not duplicate.exists():
                    raise
                result = "duplicate"

            if result != step["expect"]:
                failures.append(f"  lifecycle step[{index}]: expected {step['expect']}, got {result}")
            refs = {assignment.pk: f"${name}" for name, assignment in assignments.items()}
            actual = [{**event, "assignment": refs.get(event["assignment_pk"])} for event in events]
            for event in actual:
                del event["assignment_pk"]
            if actual != step["events"]:
                failures.append(f"  lifecycle step[{index}]: expected events {step['events']}, got {actual}")
    finally:
        for name, signal in event_signals.items():
            signal.disconnect(receivers[name])
    return failures


@pytest.mark.django_db(transaction=True)
@pytest.mark.parametrize("case_path", CASE_PATHS, ids=lambda p: p.stem)
def test_conformance(case_path: Path, settings):
    case = json.loads(case_path.read_text())
    cfg = case["config"]

    hierarchy, seen_modeled = [], False
    for name in cfg["hierarchy"]:
        if name == cfg.get("root_level"):
            hierarchy.append({"level": name})
        else:
            hierarchy.append(
                {
                    "level": name,
                    "model": "testapp.Node",
                    "parent": "parent" if seen_modeled else None,
                    "discriminator": {"level": name},
                }
            )
            seen_modeled = True
    settings.SCOPED_ACCESS = {
        "HIERARCHY": hierarchy,
        "ROLE_OWNER_LEVELS": cfg["role_owner_levels"],
        "GRANTABLE_PERMISSIONS": cfg["grantable_permissions"],
        "REAUTH": {
            "ENABLED": True,
            "TTL": case.get("reauth", {}).get("ttl", 300),
            "MODE": case.get("reauth", {}).get("mode", "single_use"),
        },
    }

    resources.clear()
    resources.register(Resource, anchor="anchor")
    cache.clear()

    fx = Fixture(case)
    failures = []
    for i, chk in enumerate(case["checks"]):
        got = _run_check(fx, chk)
        expect = sorted(chk["expect"]) if isinstance(chk["expect"], list) else chk["expect"]
        if isinstance(expect, dict) and "assignments" in expect:
            expect = {
                "permissions": sorted(expect["permissions"]),
                "assignments": sorted(expect["assignments"], key=lambda a: (a["role"], str(a["scope"]))),
            }
        if got != expect:
            failures.append(f"  check[{i}] {chk} → got {got}")

    if "reauth" in case:
        failures += _run_reauth_script(fx, case["reauth"])

    if "lifecycle" in case:
        failures += _run_lifecycle_script(fx, case["lifecycle"])

    assert not failures, f"{case_path.name}: {len(failures)} check(s) failed:\n" + "\n".join(failures)

#!/usr/bin/env python3
"""Validate render.yaml against the published Render Blueprint schema.

The official schema is fetched from https://render.com/schema/render.yaml.json
unless a local copy is supplied with --schema. In addition to JSON Schema
validation, this script enforces the v1.0 deployment invariants that the Render
schema cannot express: Key Value type and private IP allow list, no persistent
disks, service wiring, migration pre-deploy, cleanup schedule, and env wiring.
"""

from __future__ import annotations

import argparse
import json
import sys
import urllib.request
from pathlib import Path
from typing import Any

SCHEMA_URL = "https://render.com/schema/render.yaml.json"


def load_schema(path: Path | None) -> dict[str, Any]:
    if path is not None:
        return json.loads(path.read_text(encoding="utf-8"))
    with urllib.request.urlopen(SCHEMA_URL, timeout=30) as response:
        return json.loads(response.read().decode("utf-8"))


def validate_schema(document: dict[str, Any], schema: dict[str, Any]) -> list[str]:
    try:
        import jsonschema
    except ImportError:
        return ["jsonschema is required: install the 'jsonschema' package"]

    validator = jsonschema.Draft202012Validator(schema)
    errors: list[str] = []
    for error in sorted(validator.iter_errors(document), key=lambda item: list(item.path)):
        location = ".".join(str(part) for part in error.path) or "<root>"
        errors.append(f"schema: {location}: {error.message}")
    return errors


def _env_map(service: dict[str, Any]) -> dict[str, dict[str, Any]]:
    result: dict[str, dict[str, Any]] = {}
    for entry in service.get("envVars", []):
        if isinstance(entry, dict) and isinstance(entry.get("key"), str):
            result[entry["key"]] = entry
    return result


def _find_service(
    services: list[dict[str, Any]], name: str, service_type: str | None = None
) -> dict[str, Any] | None:
    for service in services:
        if service.get("name") == name:
            if service_type is None or service.get("type") == service_type:
                return service
    return None


def validate_semantics(document: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    services = document.get("services")
    if not isinstance(services, list):
        return ["render.yaml must contain a services list"]
    databases = document.get("databases", [])
    if not isinstance(databases, list) or not databases:
        errors.append("render.yaml must define a top-level Postgres database")
        databases = []

    database_names = {item.get("name") for item in databases if isinstance(item, dict)}
    service_names = {item.get("name"): item for item in services if isinstance(item, dict)}

    for service in services:
        if not isinstance(service, dict):
            continue
        name = service.get("name", "<unnamed>")
        if "disk" in service:
            errors.append(f"{name}: persistent disks are not allowed")
        if service.get("type") == "keyvalue":
            if service.get("ipAllowList") != []:
                errors.append(f"{name}: keyvalue ipAllowList must be []")
            if service.get("type") != "keyvalue":
                errors.append(f"{name}: keyvalue service has an invalid type")

    for service in services:
        if not isinstance(service, dict):
            continue
        for entry in service.get("envVars", []):
            if not isinstance(entry, dict):
                continue
            from_database = entry.get("fromDatabase")
            if isinstance(from_database, dict):
                target = from_database.get("name")
                if target not in database_names:
                    errors.append(
                        f"{service.get('name')}: {entry.get('key')} references "
                        f"unknown database {target!r}"
                    )
            from_service = entry.get("fromService")
            if isinstance(from_service, dict):
                target = from_service.get("name")
                if target not in service_names:
                    errors.append(
                        f"{service.get('name')}: {entry.get('key')} references "
                        f"unknown service {target!r}"
                    )

    kv = _find_service(services, "vibecheck-kv", "keyvalue")
    if kv is None:
        errors.append("missing keyvalue service vibecheck-kv")
    elif kv.get("ipAllowList") != []:
        errors.append("vibecheck-kv must set ipAllowList: []")

    web = _find_service(services, "vibecheck-web", "web")
    if web is None:
        errors.append("missing web service vibecheck-web")
    else:
        if web.get("runtime") != "docker":
            errors.append("vibecheck-web must use the docker runtime")
        if web.get("healthCheckPath") != "/healthz":
            errors.append("vibecheck-web must use healthCheckPath: /healthz")
        pre_deploy = str(web.get("preDeployCommand", ""))
        if "alembic upgrade head" not in pre_deploy:
            errors.append("vibecheck-web preDeployCommand must run alembic upgrade head")
        web_env = _env_map(web)
        for key in (
            "APP_ENV",
            "DATABASE_URL",
            "REDIS_URL",
            "GITHUB_TOKEN",
            "PRIMARY_ORIGIN",
            "ARTIFACT_ORIGIN",
            "MCP_ALLOWED_ORIGINS",
            "VIBECHECK_OFFLINE_DEFAULT",
            "RATE_FRESH_SCANS_PER_HOUR",
            "ARTIFACT_TTL_HOURS",
        ):
            if key not in web_env:
                errors.append(f"vibecheck-web is missing env var {key}")
        if web_env.get("GITHUB_TOKEN", {}).get("sync") is not False:
            errors.append("vibecheck-web GITHUB_TOKEN must use sync: false")
        if web_env.get("DATABASE_URL", {}).get("fromDatabase") is None:
            errors.append("vibecheck-web DATABASE_URL must come from the database")
        redis_source = web_env.get("REDIS_URL", {}).get("fromService")
        if not isinstance(redis_source, dict) or redis_source.get("type") != "keyvalue":
            errors.append("vibecheck-web REDIS_URL must come from vibecheck-kv")
        elif redis_source.get("name") != "vibecheck-kv":
            errors.append("vibecheck-web REDIS_URL must reference vibecheck-kv")

    worker = _find_service(services, "vibecheck-worker", "worker")
    if worker is None:
        errors.append("missing worker service vibecheck-worker")
    else:
        worker_env = _env_map(worker)
        for key in (
            "APP_ENV",
            "DATABASE_URL",
            "REDIS_URL",
            "PRIMARY_ORIGIN",
            "MCP_ALLOWED_ORIGINS",
            "VIBECHECK_OFFLINE_DEFAULT",
            "ARTIFACT_TTL_HOURS",
        ):
            if key not in worker_env:
                errors.append(f"vibecheck-worker is missing env var {key}")

    cron = _find_service(services, "vibecheck-cleanup", "cron")
    if cron is None:
        errors.append("missing cron service vibecheck-cleanup")
    else:
        if cron.get("schedule") != "0 * * * *":
            errors.append("vibecheck-cleanup must use schedule 0 * * * *")
        if cron.get("dockerCommand") != "/usr/local/bin/vibecheck-entrypoint cleanup":
            errors.append("vibecheck-cleanup must run the entrypoint cleanup command")

    extra_keyvalue = [
        service.get("name")
        for service in services
        if isinstance(service, dict)
        and service.get("type") == "keyvalue"
        and service.get("name") != "vibecheck-kv"
    ]
    if extra_keyvalue:
        errors.append("unexpected extra keyvalue service")

    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--file", default="render.yaml", type=Path)
    parser.add_argument("--schema", type=Path, default=None)
    parser.add_argument("--skip-schema", action="store_true")
    args = parser.parse_args(argv)

    try:
        import yaml
    except ImportError:
        print("error: PyYAML is required", file=sys.stderr)
        return 2

    document = yaml.safe_load(args.file.read_text(encoding="utf-8"))
    if not isinstance(document, dict):
        print("error: render.yaml must be a YAML mapping", file=sys.stderr)
        return 1

    errors = validate_semantics(document)
    if not args.skip_schema:
        try:
            schema = load_schema(args.schema)
        except Exception as exc:
            print(f"error: could not load Render schema: {exc}", file=sys.stderr)
            return 2
        errors.extend(validate_schema(document, schema))

    if errors:
        for error in errors:
            print(f"FAIL: {error}", file=sys.stderr)
        return 1

    print("render.yaml matches the Render Blueprint schema and v1.0 invariants.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

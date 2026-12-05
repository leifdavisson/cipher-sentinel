#!/usr/bin/env python3
# Copyright (C) 2026 Cipher Sentinel Contributors
# SPDX-License-Identifier: AGPL-3.0-only
"""
Offline CycloneDX 1.6 CBOM & OASIS SARIF 2.1.0 schema validator with
mandatory RFC 3339 date-time format enforcement.
"""

import argparse
import json
import pathlib
import re
import sys

import jsonschema

RFC3339_UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")


def build_format_checker() -> jsonschema.FormatChecker:
    checker = jsonschema.FormatChecker()

    # Register an explicit, unconditional RFC 3339 / ISO-8601 date-time checker so validation
    # never silently degrades into a no-op if optional Python sub-packages are absent.
    @checker.checks("date-time")
    def _check_rfc3339_utc(value: object) -> bool:
        if not isinstance(value, str):
            return True
        if not RFC3339_UTC_RE.match(value):
            return False
        month = int(value[5:7])
        day = int(value[8:10])
        hour = int(value[11:13])
        minute = int(value[14:16])
        second = int(value[17:19])
        return (
            1 <= month <= 12
            and 1 <= day <= 31
            and 0 <= hour <= 23
            and 0 <= minute <= 59
            and 0 <= second <= 60
        )

    # Self-test: guarantee RFC 2822 strings fail date-time checking
    if checker.conforms("Sun, 21 Nov 2027 02:19:13 +0000", "date-time"):
        raise RuntimeError("FormatChecker self-test failed: accepted RFC 2822 date-time")
    if not checker.conforms("2027-11-21T02:19:13Z", "date-time"):
        raise RuntimeError("FormatChecker self-test failed: rejected valid RFC 3339 UTC date-time")
    return checker


def load_validator(schema_dir: pathlib.Path, kind: str) -> jsonschema.Draft7Validator:
    checker = build_format_checker()
    if kind == "cbom":
        bom_schema = json.loads((schema_dir / "bom-1.6.schema.json").read_text(encoding="utf-8"))
        jsf_schema = json.loads((schema_dir / "jsf-0.82.schema.json").read_text(encoding="utf-8"))
        spdx_schema = json.loads((schema_dir / "spdx.schema.json").read_text(encoding="utf-8"))

        try:
            from referencing import Registry, Resource

            registry = (
                Registry()
                .with_resource(
                    "http://cyclonedx.org/schema/jsf-0.82.schema.json",
                    Resource.from_contents(jsf_schema),
                )
                .with_resource(
                    "jsf-0.82.schema.json",
                    Resource.from_contents(jsf_schema),
                )
                .with_resource(
                    "http://cyclonedx.org/schema/spdx.schema.json",
                    Resource.from_contents(spdx_schema),
                )
                .with_resource(
                    "spdx.schema.json",
                    Resource.from_contents(spdx_schema),
                )
            )
            return jsonschema.Draft7Validator(
                bom_schema, format_checker=checker, registry=registry
            )
        except ImportError:
            store = {
                "http://cyclonedx.org/schema/jsf-0.82.schema.json": jsf_schema,
                "jsf-0.82.schema.json": jsf_schema,
                "http://cyclonedx.org/schema/spdx.schema.json": spdx_schema,
                "spdx.schema.json": spdx_schema,
            }
            resolver = jsonschema.RefResolver.from_schema(bom_schema, store=store)
            return jsonschema.Draft7Validator(
                bom_schema, format_checker=checker, resolver=resolver
            )

    if kind == "sarif":
        sarif_schema = json.loads(
            (schema_dir / "sarif-2.1.0.schema.json").read_text(encoding="utf-8")
        )
        return jsonschema.Draft7Validator(sarif_schema, format_checker=checker)

    raise ValueError(f"Unsupported schema kind: {kind}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate CBOM or SARIF files against pinned schemas.")
    parser.add_argument("--kind", choices=["cbom", "sarif"], required=True)
    parser.add_argument("--input", type=pathlib.Path, required=True)
    parser.add_argument(
        "--schema-dir",
        type=pathlib.Path,
        default=pathlib.Path(__file__).resolve().parent.parent / "schemas",
    )
    parser.add_argument("--require-non-empty-components", action="store_true")
    args = parser.parse_args()

    doc = json.loads(args.input.read_text(encoding="utf-8"))
    validator = load_validator(args.schema_dir, args.kind)
    errors = list(validator.iter_errors(doc))
    if errors:
        for err in errors:
            path = ".".join(str(p) for p in err.absolute_path) or "<root>"
            print(f"SCHEMA FAIL [{args.kind}] at {path}: {err.message}", file=sys.stderr)
        return 1

    if args.kind == "cbom" and args.require_non_empty_components:
        comps = doc.get("components", [])
        if not comps:
            print("SEMANTIC FAIL [cbom]: components array is empty", file=sys.stderr)
            return 1

    print(f"OK [{args.kind}]: {args.input} passed strict pinned schema validation.")
    return 0


if __name__ == "__main__":
    sys.exit(main())

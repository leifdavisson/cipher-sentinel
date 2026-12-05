# Pinned Validation Schemas (`schemas/`)

Pinned official JSON Schemas used by CI and integration tests to validate `cipher-sentinel` exports offline without network drift:

| File | Standard | Upstream Source | License | SHA-256 |
|------|----------|-----------------|---------|---------|
| `bom-1.6.schema.json` | [OWASP CycloneDX v1.6](https://cyclonedx.org/docs/1.6/json/) | [`CycloneDX/specification` (`1.6` tag)](https://github.com/CycloneDX/specification/blob/1.6/schema/bom-1.6.schema.json) | `Apache-2.0` | `3e92dddbc30cf7f6a02b80f0942b1a4cfd4fb1c26f1dfc4310afa9d613cafb93` |
| `jsf-0.82.schema.json` | [JSON Signature Format (JSF) 0.82](https://cyberphone.github.io/doc/security/jsf.html) (`$ref` dependency of CycloneDX 1.6) | [`CycloneDX/specification` (`1.6` tag)](https://github.com/CycloneDX/specification/blob/1.6/schema/jsf-0.82.schema.json) | `Apache-2.0` | `8bae002c25e723db7ee1f26afde680ae1a2b1a8f6b4b4b0fd65dc3becb090aae` |
| `spdx.schema.json` | [SPDX License IDs](https://spdx.dev/use/specifications/) ([`spdx/spdx-spec`](https://github.com/spdx/spdx-spec), `$ref` dependency of CycloneDX 1.6) | [`CycloneDX/specification` (`1.6` tag)](https://github.com/CycloneDX/specification/blob/1.6/schema/spdx.schema.json) | `Apache-2.0` | `baa9d3bd1ed57b6751b0887edead6b5063ff53ff7429cf85d476c6c94af0166e` |
| `sarif-2.1.0.schema.json` | [OASIS SARIF v2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html) | [SchemaStore `sarif-2.1.0.json`](https://json.schemastore.org/sarif-2.1.0.json) | Permissive / OASIS | `c96eb2d311c37b0a38cbd18c52d79a68f778bbd2d831abed7412d9850740f785` |

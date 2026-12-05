# Corresponding Source Offer (GNU AGPLv3 §6 & §13)

`cipher-sentinel` (`sentinel`) is free software licensed strictly under the **GNU Affero General Public License v3.0 (`AGPL-3.0-only`)**.

## Accessing the Complete Corresponding Source

In compliance with Sections 6 and 13 of the [GNU Affero General Public License v3.0](https://www.gnu.org/licenses/agpl-3.0.html):

1. **Source Repository:** Complete Corresponding Source code (including `Cargo.toml`, `Cargo.lock`, formal verification proof harnesses, build scripts, and `Dockerfile`) is publicly available at:
   - Official Repository: <https://github.com/leifdavisson/cipher-sentinel>
2. **Release Tag Match:** Every compiled binary release (`vX.Y.Z`) corresponds 1:1 to the Git tag `vX.Y.Z` on the official repository above and can be rebuilt reproducibly using `scripts/build-binaries.sh` or `docker build -t cipher-sentinel .`.
3. **Network / SaaS Interaction (§13):** If you modify `cipher-sentinel` and allow users to interact with it remotely over a computer network (e.g., via a web dashboard or hosted API), you **must** prominently offer all remote users access to the Complete Corresponding Source of your modified version under `AGPL-3.0-only`.

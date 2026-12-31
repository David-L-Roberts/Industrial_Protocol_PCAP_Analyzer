# 02: Deploy CLI image via opt-in Docker Compose profile with mounted inputs and FAT/SAT documentation

**What to build:** Enable operators to deploy the packaged CLI image alongside the existing infrastructure stack using an opt-in Docker Compose profile (`cli`). The `cli` service (container name `protocol_analyzer_cli`) uses an `image:`-only reference configurable via `ANALYZER_CLI_IMAGE` (defaulting to `protocol-analyzer-cli:latest`, with no `build:` section), restarts unless stopped, enables clean `init` signal handling for instant shutdown, and waits for a healthy TimescaleDB service while keeping MinIO optional.

A configurable host input directory (`ANALYZER_DATA_DIR`, defaulting to a gitignored local `data` directory) is bind-mounted read-only at `/data` so relative capture and tag-mapping paths referenced inside session manifests resolve automatically from the container working directory. Pre-wired internal-network environment variables (`TIMESCALE_CONNECTION_STRING`, `MINIO_ENDPOINT`, `MINIO_BUCKET`, `MINIO_ACCESS_KEY`, `MINIO_SECRET_KEY`, and `MINIO_USE_SSL`) reuse the existing Compose credential variables so operators attaching with `docker exec -it protocol_analyzer_cli bash` can run standard `TestSession` analysis commands without manually assembling internal hostnames or credentials.

Supporting configuration defaults and ignore rules are updated, and end-to-end operator documentation is added covering publishing the framework-dependent Linux CLI, building the Docker image, offline FAT/SAT transfer via `docker save` and `docker load`, launching the `cli` Compose profile, and running interactive `TestSession` analyses (both TimescaleDB-only and with MinIO archiving). No wrapper build scripts or CLI C# source changes are included.

**Blocked by:** 01: Package pre-built Linux CLI into a tshark-enabled Docker image

**Status:** ready-for-agent

- [ ] The root Docker Compose definition adds a `cli` service named `protocol_analyzer_cli` under the opt-in `cli` profile so normal stack startup is unaffected unless the profile is requested.
- [ ] The service specifies `image:` only (configurable via `ANALYZER_CLI_IMAGE`, defaulting to `protocol-analyzer-cli:latest`) with no `build:` block, sets `restart: unless-stopped` and `init: true`, and depends on TimescaleDB being healthy while keeping MinIO optional.
- [ ] The host input directory configured via `ANALYZER_DATA_DIR` (defaulting to a local `data` directory) is bind-mounted read-only to `/data` so manifests, tag-mapping CSVs, and capture files resolve relative paths immediately.
- [ ] Internal-network environment variables (`TIMESCALE_CONNECTION_STRING`, `MINIO_ENDPOINT`, `MINIO_BUCKET`, `MINIO_ACCESS_KEY`, `MINIO_SECRET_KEY`, and `MINIO_USE_SSL`) are injected into the container using existing Compose credential variables and internal service hostnames.
- [ ] Example environment configuration documents `ANALYZER_CLI_IMAGE` and `ANALYZER_DATA_DIR` defaults, and repository ignore rules ignore the default local `data` directory.
- [ ] Operator documentation covers the full workflow: publishing the framework-dependent Linux CLI, building the image, offline FAT/SAT transfer via `docker save` and `docker load`, starting the stack with the `cli` profile, and running standard `TestSession` analysis commands inside `docker exec -it protocol_analyzer_cli bash` (with and without MinIO archiving).
- [ ] No CLI C# source changes and no wrapper build scripts are added.
- [ ] On a Docker host, starting the `cli` profile brings up `protocol_analyzer_cli` alongside healthy TimescaleDB, shows mounted read-only inputs under `/data`, and completes a `TestSession` analysis end-to-end using the injected environment variables.

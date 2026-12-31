# 01: Package pre-built Linux CLI into a tshark-enabled Docker image

**What to build:** Package the pre-built, framework-dependent `linux-x64` CLI publish output into a lightweight Debian Bookworm .NET 8 runtime container image (`mcr.microsoft.com/dotnet/runtime:8.0`) with `tshark` installed non-interactively and `TSHARK_PATH` set so the container can dissect PCAP/PCAPNG captures directly. Operators can attach to a running container via an interactive shell and run standard `TestSession` commands using either `Analyzer.Cli` or the lowercase `analyzer` alias from any directory, while one-off container runs continue to work because no fixed entrypoint is imposed.

The image runs as the non-root `app` user (UID 1654), defaults its working directory to `/data`, and stays alive via an idle keep-alive default command (`sleep infinity`). Executable permissions on the published binary are ensured explicitly for cross-OS publishing. Packaging lives under the repository's existing CLI Docker configuration area with tight build-context ignore rules so only the pre-built Linux CLI publish artifacts are sent to the Docker daemon. No CLI C# source changes and no wrapper build scripts are introduced; the local framework-dependent Linux CLI publish output is refreshed against the current commit as part of verification.

**Blocked by:** None (can start immediately)

**Status:** resolved

- [x] A Dockerfile under the repository's Docker CLI configuration area packages the pre-built framework-dependent `linux-x64` CLI publish output on top of `mcr.microsoft.com/dotnet/runtime:8.0` (Debian Bookworm) without building from source inside Docker.
- [x] `tshark` is installed non-interactively via system packages with package caches cleaned, and `TSHARK_PATH` points to the installed `tshark` executable.
- [x] Executable permissions are set on the CLI binary, and both `Analyzer.Cli` and a lowercase `analyzer` alias are available on `PATH` from any working directory.
- [x] The container runs as the non-root `app` user (UID 1654), sets `/data` as the working directory, leaves `ENTRYPOINT` unset, and uses an idle keep-alive default command (`sleep infinity`) suitable for interactive `docker exec` sessions.
- [x] Docker build-context ignore rules exclude repository metadata, source, tests, local captures, and unrelated publish targets so only the pre-built Linux CLI publish artifacts are included in the build context.
- [x] CLI C# source code remains unchanged and no shell or PowerShell wrapper build scripts are added.
- [x] The local framework-dependent `linux-x64` CLI publish output is refreshed against current `HEAD`, and unit tests pass without external binaries or a live database.
- [x] Standalone container verification passes (on a Docker host): building the image succeeds with a minimal context, `id` reports the non-root `app` user (UID 1654), `pwd` reports `/data`, and `Analyzer.Cli --help`, `analyzer --help`, and `tshark --version` all execute cleanly.

# Pre-built framework-dependent linux-x64 CLI runtime image with tshark.
# Publish first, then build from the repository root:
#   dotnet publish src/Analyzer.Cli/Analyzer.Cli.csproj -c Release -r linux-x64 --no-self-contained -o publish/linux-cli/
#   docker build -f docker/cli/Dockerfile -t protocol-analyzer-cli:latest .
FROM mcr.microsoft.com/dotnet/runtime:8.0

RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends tshark \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/* \
    && test -x /usr/bin/tshark

ENV TSHARK_PATH=/usr/bin/tshark

COPY publish/linux-cli/ /app/

RUN chmod -R a+rX /app \
    && chmod 0755 /app/Analyzer.Cli \
    && ln -s /app/Analyzer.Cli /usr/local/bin/Analyzer.Cli \
    && ln -s /app/Analyzer.Cli /usr/local/bin/analyzer \
    && mkdir -p /data \
    && chown app:app /data

WORKDIR /data
USER app

CMD ["sleep", "infinity"]

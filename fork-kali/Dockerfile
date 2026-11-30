ARG KALI_BASE=kalilinux/kali-rolling@sha256:d1d7e581ed60b0bbf9cb8a4bc853526355978f3b943d3a1d7dc7ce209e4231b6

# Builder stage: the pinned Python analyzers and their build dependencies live in a virtualenv here. Only the
# virtualenv and the validated rules are copied into the final image; the runtime packages the labs use stay.
FROM ${KALI_BASE} AS builder
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates gcc libc6-dev python3 python3-dev python3-pip python3-venv && \
    rm -rf /var/lib/apt/lists/*
RUN python3 -m venv /opt/opencyber/venv && \
    /opt/opencyber/venv/bin/pip install --no-cache-dir checkov==3.3.26 semgrep==1.178.0 schemathesis==3.39.16 && \
    /opt/opencyber/venv/bin/checkov --version > /dev/null && \
    /opt/opencyber/venv/bin/schemathesis --version > /dev/null && \
    /opt/opencyber/venv/bin/pip freeze > /opt/opencyber/pip-freeze.txt
# Curated offline Semgrep rules. Validated at build time, so a broken rule fails the image instead of a job.
COPY rules/semgrep /opt/opencyber/rules/semgrep
RUN SEMGREP_SEND_METRICS=off /opt/opencyber/venv/bin/semgrep --validate --metrics=off --config /opt/opencyber/rules/semgrep

FROM ${KALI_BASE}
ARG OPENCODE_REVISION=unknown
LABEL org.opencyber.kali.version="9"
LABEL org.opencontainers.image.title="OpenCyber toolbox"
LABEL org.opencontainers.image.description="Bounded Kali tool source for authorized OpenCyber assessments"
LABEL org.opencontainers.image.source="https://github.com/nilparra-dev/opencyber"
LABEL org.opencontainers.image.version="9"
LABEL org.opencontainers.image.revision="${OPENCODE_REVISION}"
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
    aapt android-framework-res binutils binwalk gcc libc6-dev ca-certificates curl dnsutils ffuf file git iproute2 jq katana libcap2-bin nmap nuclei openssl openssh-server python3 python3-pefile python3-pip python3-venv \
    nftables nodejs ripgrep sqlmap unzip wget whois && \
    setcap -r /usr/lib/nmap/nmap && \
    mkdir -p /opt/opencyber /work && \
    dpkg-query -W > /opt/opencyber/packages.txt && \
    chmod 1777 /work && rm -rf /var/lib/apt/lists/*
COPY --from=builder /opt/opencyber/venv /opt/opencyber/venv
COPY --from=builder /opt/opencyber/pip-freeze.txt /opt/opencyber/pip-freeze.txt
COPY --from=builder /opt/opencyber/rules/semgrep /opt/opencyber/rules/semgrep
# Curated offline Nuclei templates. The build validates them, and the executor verifies the manifest id against the
# selected operator profile before every Nuclei run.
COPY nuclei-templates /opt/opencyber/nuclei-templates
RUN dpkg-query -W -f='${Package} ${Version}\n' ffuf katana nuclei > /opt/opencyber/fuzz-versions.txt && \
    printf 'schemathesis %s\n' "$(sed -n 's/^schemathesis==//p' /opt/opencyber/pip-freeze.txt)" >> /opt/opencyber/fuzz-versions.txt && \
    nuclei -validate -duc -nc -t /opt/opencyber/nuclei-templates/templates > /opt/opencyber/nuclei-validation.txt 2>&1 && \
    chmod 0644 /opt/opencyber/fuzz-versions.txt /opt/opencyber/nuclei-validation.txt
# The workload runs as UID/GID 1000. Without an account for it, Python pwd lookups fail and binwalk extraction aborts.
RUN groupadd --gid 1000 opencyber && useradd --uid 1000 --gid 1000 --home-dir /work --no-create-home --shell /usr/sbin/nologin opencyber
ENV HOME=/work TMPDIR=/tmp
USER 1000:1000
WORKDIR /work
CMD ["sleep", "infinity"]

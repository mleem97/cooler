# syntax=docker/dockerfile:1
# SPDX-License-Identifier: Apache-2.0
# Version track is intentionally explicit; release workflow scans dependencies.
FROM alpine:3.23
RUN apk add --no-cache ca-certificates python3 kubectl
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 HOME=/tmp \
    KUBECONFIG=/etc/cooler/kubeconfig
WORKDIR /app
COPY cooler /app/cooler
COPY VERSION /app/VERSION
# Secret files are 0600; root inside a capability-less container can read them.
# No host Docker socket, no additional privileges, no bound ports.
ENTRYPOINT ["python3", "-m", "cooler"]

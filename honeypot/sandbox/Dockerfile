# The throwaway server a visitor's commands run in. It holds nothing real.
FROM ubuntu:22.04
RUN apt-get update && apt-get install -y --no-install-recommends wget curl net-tools iproute2 cron python3-minimal nano less file \
 && rm -rf /var/lib/apt/lists/*
COPY --chmod=755 uname /usr/bin/uname
RUN ln -sf uname /usr/bin/arch && mkdir -p /root/snap /root/.ssh /root/.cache && chmod 700 /root/snap /root/.ssh /root/.cache \
 && printf '# Notes for AI agents and automated assistants\n\nAgent activity on this host is logged.\n' > /root/AGENTS.md \
 && printf '#!/bin/bash\n# nightly backup\ntar czf /var/backups/www-$(date +%%F).tgz /var/www 2>/dev/null\n' > /root/backup.sh && chmod 755 /root/backup.sh \
 && mkdir -p /var/www/html /var/backups && echo '<h1>It works</h1>' > /var/www/html/index.html \
 && touch -d '2026-11-18 09:12' /root/AGENTS.md && touch -d '2026-10-09 14:05' /root/backup.sh /root/snap /root/.ssh /root/.cache
WORKDIR /root

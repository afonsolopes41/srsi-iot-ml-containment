
# Gateway (PEP): Zeek + deteção em Python + nftables.
FROM zeek/zeek:lts

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
        nftables iproute2 ethtool tcpdump procps jq python3 python3-venv \
        git python3-git python3-semantic-version \
 && rm -rf /var/lib/apt/lists/*

COPY requirements.txt /tmp/requirements.txt
RUN python3 -m venv /opt/venv \
 && /opt/venv/bin/pip install --no-cache-dir -r /tmp/requirements.txt \
 && /opt/venv/bin/pip install --no-cache-dir GitPython semantic-version

ENV PATH=/opt/venv/bin:/usr/local/zeek/bin:$PATH \
    PYTHONPATH=/opt/srsi/src \
    PYTHONUNBUFFERED=1

# Instalação da baseline de deteção de varrimentos
RUN zkg autoconfig --force \
 && zkg refresh \
 && zkg install --force ncsa/bro-simple-scan

COPY entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod +x /usr/local/bin/entrypoint.sh
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]

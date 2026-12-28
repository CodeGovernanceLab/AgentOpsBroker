# VPS Broker Unix Socket Proxy

Credential-isolated local proxy for Linux development hosts (e.g., Coordinator VPS).

Instead of giving the `dev` user direct read access to the Broker device token,
`agentops-broker-proxy` runs under a dedicated `agentops-broker` system user,
reads `/etc/agentops-broker/{url,device}`, exposes a `0660` Unix socket at
`/run/agentops-broker/proxy.sock` (group `dev`), and forwards allowlisted headers
to the Cloudflare Worker `POST /v1/token` endpoint with its own
`Authorization: Bearer <device>` and `User-Agent` headers.

## First-Time Install

1. Create the service user and credential directory (root-only write, service-user read):

   ```sh
   sudo useradd --system --no-create-home --shell /usr/sbin/nologin agentops-broker
   sudo install -d -o root -g agentops-broker -m 0750 /etc/agentops-broker
   ```

2. Place the Worker endpoint URL and device token (without echoing the token):

   ```sh
   printf 'https://agentops-builder.<subdomain>.workers.dev/v1/token\n' \
     | sudo tee /etc/agentops-broker/url >/dev/null
   read -r -s -p 'Broker device token: ' V; echo
   printf '%s\n' "$V" | sudo tee /etc/agentops-broker/device >/dev/null
   unset V
   sudo chown root:agentops-broker /etc/agentops-broker/url /etc/agentops-broker/device
   sudo chmod 0640 /etc/agentops-broker/url /etc/agentops-broker/device
   ```

3. Install the proxy script and systemd unit, then enable and start the service:

   ```sh
   sudo install -d -m 0755 /usr/local/libexec
   sudo install -o root -g root -m 0755 vps-proxy/agentops-broker-proxy.py /usr/local/libexec/agentops-broker-proxy.py
   sudo install -o root -g root -m 0644 vps-proxy/agentops-broker-proxy.service /etc/systemd/system/agentops-broker-proxy.service
   sudo systemctl daemon-reload
   sudo systemctl enable --now agentops-broker-proxy
   ```

## Optional Memory Limit Drop-in

To bound steady-state memory usage (`MemoryHigh=128M`, `MemoryMax=256M`, `MALLOC_ARENA_MAX=2`), install the example systemd drop-in:

```sh
sudo install -d -m 0755 /etc/systemd/system/agentops-broker-proxy.service.d
sudo install -o root -g root -m 0644 vps-proxy/agentops-broker-proxy.service.d-memory.conf.example \
  /etc/systemd/system/agentops-broker-proxy.service.d/memory.conf
sudo systemctl daemon-reload
sudo systemctl restart agentops-broker-proxy
```

## Upgrade

```sh
sudo install -o root -g root -m 0755 vps-proxy/agentops-broker-proxy.py /usr/local/libexec/agentops-broker-proxy.py
sudo install -o root -g root -m 0644 vps-proxy/agentops-broker-proxy.service /etc/systemd/system/agentops-broker-proxy.service
sudo systemctl daemon-reload
sudo systemctl restart agentops-broker-proxy
```

## Verification

Confirm the installed file checksum matches the repository and that the running service entered `active` after the upgrade:

```sh
sha256sum vps-proxy/agentops-broker-proxy.py /usr/local/libexec/agentops-broker-proxy.py
systemctl show -p ActiveState -p ActiveEnterTimestamp agentops-broker-proxy
test -S /run/agentops-broker/proxy.sock && echo "socket OK"
agentops-builder check CodeGovernanceLab/AgentOpsBroker read
```

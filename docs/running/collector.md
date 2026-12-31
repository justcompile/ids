# Collector and dashboard

## All in one process

```sh
sudo ids serve --sensor en0 --agent
```

## Distributed

Run one collector, and point any number of sensors and agents at it:

```sh
# collector (dashboard + ingest API)
ids serve --listen 0.0.0.0:8080 --token "$IDS_TOKEN"

# on each network tap / host
sudo IDS_TOKEN=... ids sensor -i eth0 --forward http://collector:8080
sudo IDS_TOKEN=... ids agent --forward http://collector:8080
```

Forwarders send alerts in batches and a heartbeat with engine statistics every 10 s. While the collector is unreachable they buffer up to 10,000 alerts and retry with back-off. `https://` URLs work as well.

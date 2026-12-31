# Alert format

```json
{
  "id": "1dfb5bdb-4734-4577-9a08-e84e79825746",
  "timestamp": "2026-12-17T23:26:21.038759Z",
  "event_type": "alert",
  "sensor": "edge-1",
  "source": "network",
  "kind": "signature",
  "severity": "high",
  "rule_id": "NET-1010",
  "title": "SQL injection attempt",
  "src_ip": "203.0.113.77", "src_port": 37069,
  "dst_ip": "10.0.0.10", "dst_port": 80,
  "proto": "tcp",
  "tags": ["web", "sqli", "initial-access", "T1190"],
  "process": { "pid": 3213, "name": "curl", "exe": "curl", "user": "deploy",
               "unit": "backup.service", "cgroup": "/system.slice/backup.service" },
  "details": {
    "http": { "method": "GET", "uri": "/products.php?id=1%20UNION%20SELECT%20username,password%20FROM%20users--",
              "host": "10.0.0.10", "user_agent": "sqlmap/1.7.2#stable (https://sqlmap.org)" },
    "payload_len": 160,
    "tcp_flags": "PA"
  }
}
```

`process` is present on network alerts about a TCP connection made by a process on the sensor's own host, when the sensor could tell which one (Linux only), and on host alerts about a process. For a process in a container it has `container` (the 12-character ID) instead of `unit`, and in a Kubernetes pod `pod_uid` as well, with `k8s` (`namespace`, `pod`, `container`, `workload`, `node`) where ids can ask the API (`[kubernetes]`). `src_k8s` and `dst_k8s` name the pod (`namespace`, `pod`, `workload`, `node`) or Service (`namespace`, `service`) an address belonged to at the alert's time. Host rules can match these too (`unit`, `container`, `pod_uid` and `cgroup` of a process event). `translated: true` means the connection's address was translated on its way out, as for a container on a bridge network. That process was matched by the remote address and the time alone, so the match is likely but not certain.

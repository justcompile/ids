# Configuration

Every setting has a default, so no configuration file is required. `./ids.toml` is picked up automatically if present; otherwise pass `--config`.

- [`config/ids.example.toml`](https://github.com/justcompile/ids/blob/main/config/ids.example.toml) documents every key; it is [below](#every-key).
- `ids config` prints the effective configuration.
- The most useful knobs are `[detect.vars] HOME_NET`, the per-detector thresholds, `general.min_severity`, and the agent's watched paths.

## Every key

```toml
{{#include ../../config/ids.example.toml}}
```

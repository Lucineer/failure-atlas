# failure-atlas

Comprehensive failure taxonomy and recovery for the fleet. Classification, detection, isolation, and recovery procedures for all failure modes.

## Failure Classes

| Class | Description | Example |
|-------|-------------|---------|
| Hard | Hardware failure | Actuator stuck, sensor dead |
| Soft | Software failure | Container crash, OOM |
| Transient | Temporary | Network lost, sensor timeout |
| Human Error | Operator mistake | Wrong waypoints |
| Human Malicious | Deliberate | Unauthorized access |
| Ecosystem Fragment | Fork divergence | Incompatible APIs |
| Ecosystem Centralize | Platform lock-in | Cloud dependency |
| Ecosystem Policy | Governance | License violation |

## Built-in Failure Modes

- `sensor_timeout` — Sensor stopped reporting
- `gpu_oom` — Model exceeded GPU memory
- `jetson_thermal` — SoC thermal throttle
- `network_lost` — Lost fleet connectivity
- `actuator_stuck` — Physical actuator failure
- `container_crash` — Application crash loop
- `git_corruption` — Repository corruption
- `safety_violation` — Safety constraint breach

## Usage

```python
from atlas import FailureAtlas, FailureEvent, Severity

atlas = FailureAtlas()

# Report a failure
event = FailureEvent(
    mode_id="sensor_timeout", vessel_id="vessel-01",
    severity=Severity.MEDIUM,
    details={"sensor": "gps_0", "last_reading_age": 30})

response = atlas.report(event)
# → {"action": "retry", "attempt": 1, "max_retries": 5, "delay_s": 2.0, ...}

# List known failure modes
modes = atlas.list_modes(domain="marine", severity=Severity.HIGH)

# Stats
stats = atlas.stats()
# → {"total_events": 42, "top_failures": [("network_lost", 15), ...]}
```

Part of the [Lucineer ecosystem](https://github.com/Lucineer/the-fleet).

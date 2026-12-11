# Demonstration, simulation, evaluation and benchmarks

All commands run from the repository root with the agent installed (`pip install -e agent`). The simulator touches
only `data/simulation_workspace`, which must be created with `--init-sandbox` on an empty or missing directory.

## The five-step KTU demonstration

**1. Build the sandbox and baseline**

```bash
python scripts/simulate_file_activity.py --scenario setup --files 20 --init-sandbox
fileguard canary create
fileguard init
fileguard baseline verify
```

Expected: `baseline v1 with ...` and `manifest authentic`. (A second `fileguard init` after the canaries creates v2.)

**2. Start monitoring** in a second terminal: `fileguard watch`.

**3. Benign activity: no alert**

```bash
python scripts/simulate_file_activity.py --scenario normal_create --files 5
```

Expected: no incident. New files are not in the baseline, so they do not alert.

**4. Suspicious activity: alert with explanation**

| Scenario | Command suffix | Expected result with the example policy |
|---|---|---|
| Single tampering | `--scenario tamper_single` | One LOW incident, risk 15 |
| Single deletion | `--scenario delete_single` | One LOW incident, risk 15 |
| Mass rename | `--scenario mass_rename --files 10` | HIGH, risk 65 (unauthorized change, mass rename, unfamiliar extension) |
| Mass deletion | `--scenario repeated_delete --files 6` | MEDIUM, risk 50 |
| Modification burst | `--scenario modify_burst --files 12` | Alerts rise as files accumulate |
| High-entropy rewrite | `--scenario entropy_replace --files 12` | Entropy is a supporting indicator; combined with a burst it raises the score |
| Canary modified | `--scenario canary_modify` | CRITICAL |
| Canary deleted | `--scenario canary_delete` | CRITICAL, capped at 100 |
| Everything | `--scenario combined --files 20` | CRITICAL, capped at 100 |

These expectations come from reading the code and the example weights; they have not been observed. A modification of
a baseline file is reported even when it was a legitimate edit, because it is unapproved until you approve it.
Scenarios operate on files left by the previous scenario, so run `cleanup`, `setup`, `canary create` and `init` again
between unrelated experiments, and wait at least 65 seconds so incidents do not merge (the correlation gap is twice
the 30 second detection window).

```bash
fileguard incidents --explain
```

**5. Review and report**

```bash
fileguard report --format json --out data/reports/report.json
fileguard report --format csv --out data/reports/report.csv
```

With the backend running and the agent registered, the same incident appears in the dashboard under **Alerts** and
**Incidents** with its evidence timeline.

## Cleanup

```bash
python scripts/simulate_file_activity.py --scenario cleanup
```

Removes only files the simulator recorded. Add `--dry-run` to any command to see what it would do.

## Detection evaluation

`scripts/evaluate_detection.py` needs labelled runs of both benign and malicious scenarios and refuses to compute
metrics otherwise.

```bash
fileguard report --format json --out data/reports/report.json
python scripts/evaluate_detection.py --report data/reports/report.json
```

- **Evaluation unit:** one simulator run (consecutive operations of one scenario).
- **Positive class:** a run containing at least one operation labelled malicious.
- **Predicted positive:** an incident of at least `--min-severity` (default MEDIUM) starting inside the run window plus a grace period.
- **Latency:** first matching incident time minus first malicious operation time.
- Because single tampering and single deletion score LOW, they count as misses at the default MEDIUM filter. Use
  `--min-severity LOW` to include them, and say which setting you used.

Outputs: `data/reports/evaluation.json`, `.csv` and `.html` with timestamps, version, OS and configuration. They are
labelled as controlled-simulation metrics.

### Metric definitions

- **Precision** = TP / (TP + FP). **Recall** = TP / (TP + FN). **F1** = 2 x precision x recall / (precision + recall).
- **False-positive rate** = FP / (FP + TN).
- **Detection latency** = seconds from the first malicious operation to the first matching incident.

## Performance benchmark

```bash
python scripts/benchmark_performance.py --files 2000 --file-kb 64 --large-mb 256
```

Use smaller values on a small disk (`--files 500 --large-mb 64`). It reports baseline time, verification time, SHA-256
throughput, mismatch detection rate, large-file hashing, entropy sampling, detector throughput, CPU and memory, in
`data/reports/benchmark.json`, `.csv` and `.html`. Results describe the machine that ran them. It does not measure
backend transmission delay, dashboard refresh latency, or end-to-end watcher event rate.

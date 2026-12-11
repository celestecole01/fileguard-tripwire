# Viva preparation

Short answers, tied to what this project actually does.

## Fundamentals

**What is File Integrity Monitoring?** Verifying that files still match a trusted record, here a SHA-256 hash in an
authenticated baseline, and reporting any difference.

**What is ransomware?** Malware that makes data unusable, typically by encrypting files, renaming them, and deleting
originals, then demanding payment.

**What is a host-based intrusion detection system?** Software on the protected computer that watches local activity
for attacks. FileGuard watches file activity on each host.

**What is behavioural detection?** Judging activity by patterns, such as many files changing quickly, instead of
matching known malware signatures.

**What is a canary file?** A decoy file nobody should touch. Any change or deletion is suspicious, which gives a
very low-noise signal.

**What is incident correlation?** Grouping related indicators and file events into one incident so an administrator sees one story.
The correlator joins events separated by less than twice the detection window.

## Detection

**What is Shannon entropy?** A measure of randomness, \(H = -\sum p_i \log_2 p_i\), from 0 for constant data up to
8 bits per byte for uniformly random bytes.

**Why is high entropy suspicious?** Encrypted data looks random, so a readable file becoming near 8 bits per byte is a
sign of encryption.

**Why can entropy give false positives?** Compressed archives, images and many modern document formats are already
high entropy. FileGuard needs a high absolute value plus a large jump, and treats it as a supporting indicator that
alone scores low.

**How is mass modification detected?** A sliding window (30 seconds in the example policy) counts distinct modified
files; reaching the threshold (10 files) raises `mass_modification`. The same file changing repeatedly counts once.

**How does risk scoring work?** Each distinct indicator has a configurable weight (for example mass rename 30, mass
deletion 35, canary modification 80). Weights are summed once per indicator, capped at 100, and mapped to LOW,
MEDIUM, HIGH or CRITICAL (boundaries 0, 30, 60, 85).

**How does the canary improve detection?** It needs no threshold: one touch is enough, so it can alert before
the burst thresholds are met.

**Why is the baseline HMAC-authenticated, and what are its limits?** So that editing the baseline to hide a change is
detected. If an attacker has administrator or root access they can also read the key, so keep an off-host copy.

## Evaluation

**How is detection accuracy evaluated?** With labelled simulator runs: each run is benign or malicious, and an
incident in the run's window counts as a detection. Metrics from this are simulation results, not real-world accuracy.

**What are precision, recall, F1 and false-positive rate?** Precision: of the alerts raised, the share that were real.
Recall: of the real attacks, the share detected. F1: their harmonic mean. False-positive rate: share of benign runs
that raised an alert.

**How is detection latency measured?** Time from the first malicious operation to the first matching incident.

**How are Windows and Linux differences tested?** Platform-specific tests are marked by skip conditions (POSIX
permissions, symlinks) and the live watcher tests depend on the host. They must be run on real Windows and Ubuntu
machines; this has not been done.

## Likely probing questions

- **Why no machine learning?** Deterministic, explainable rules are easier to defend and to audit; an anomaly model
  could only be an optional, non-authoritative addition.
- **What if the watcher misses events?** A periodic reconcile scan and a startup scan compare the disk to the
  baseline, so absence of an event is never treated as absence of change.
- **What if the backend is down?** Detection continues; events wait in a durable SQLite queue and are re-sent idempotently.
- **What does not work yet?** See [status.md](status.md).

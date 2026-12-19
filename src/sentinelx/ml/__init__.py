"""Machine-learning anomaly detection for SentinelX.

The pipeline has four small steps, each in its own module:

  history.py   - generate weeks of *normal* activity to learn a baseline from
  features.py  - turn raw events into one row of numbers per (source, hour)
  model.py     - train, save, load and run an Isolation Forest on those rows
  evaluate.py  - measure the model against the lab's answer key and compare it
                 with simple rules

An anomaly is "unlike the baseline", not "malicious". Every score comes with
the features that made it unusual so an analyst (or the agent) can decide.
"""

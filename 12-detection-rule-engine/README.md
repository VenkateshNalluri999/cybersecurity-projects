# Detection Rule Engine

A small Sigma-inspired engine that runs JSON detection rules over event logs.

## Features

- Rules are data: add one without touching the code
- Supports exact, contains, startswith, endswith and regex matching, plus exclusions
- Sample rules are mapped to MITRE ATT&CK

## Usage

```
python engine.py samples/events.jsonl
```

Output:

```
line 2: [HIGH] PowerShell with an encoded command (T1059.001)
line 2: [HIGH] Office application started a script host (T1566.001)
line 4: [CRITICAL] Windows Security log cleared (T1070.001)
3 alert(s)
```

Exit codes: 0 means clean, 1 means findings, 2 means an error.

## Limitations

Uses its own JSON format, not Sigma YAML, and looks at one event at a time.

## Tests

```
python -m unittest
```

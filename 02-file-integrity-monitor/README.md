# File Integrity Monitor

Records SHA-256 hashes of a folder and reports files that were added, removed or modified.

## Features

- Streams files, so large ones are fine
- Can sign the baseline with HMAC (`FIM_KEY`) to reveal tampering
- Never follows symbolic links

## Usage

```
python fim.py baseline /path/to/folder --db baseline.json
python fim.py check /path/to/folder --db baseline.json
```

Exit codes: 0 means clean, 1 means findings, 2 means an error.

## Limitations

Runs on demand, not in real time. Keep the baseline and key away from the monitored machine.

## Tests

```
python -m unittest
```

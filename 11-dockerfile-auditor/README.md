# Dockerfile Auditor

Static security checks for Dockerfiles.

## Features

- Finds root containers, unpinned images and secrets in ENV or ARG
- Catches `curl | bash` and `chmod 777`
- Understands multi-stage builds and line continuations

## Usage

```
python dockerfile_auditor.py samples/Dockerfile.insecure
```

Output:

```
line 1: [MEDIUM] unpinned-image: pin 'python:latest' to a version or digest
line 1: [HIGH] runs-as-root: final stage runs as root: add a USER instruction
line 2: [HIGH] secret-in-image: ENV stores a secret in the image history
line 3: [HIGH] pipe-to-shell: RUN pipes a download straight into a shell
line 4: [MEDIUM] world-writable: chmod 777 makes files writable by everyone
line 5: [MEDIUM] ssh-exposed: containers should not run an SSH server
6 finding(s)
```

Exit codes: 0 means clean, 1 means findings, 2 means an error.

## Limitations

Does not inspect base images, so an image that already sets a non-root user is still flagged.

## Tests

```
python -m unittest
```

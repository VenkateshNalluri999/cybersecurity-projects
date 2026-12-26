# IOC Extractor

Pulls indicators of compromise out of threat reports.

## Features

- Extracts URLs, domains, IPv4 addresses, emails, hashes and CVEs
- Understands defanged text such as `hxxp` and `[.]`
- Prints defanged output so that links cannot be clicked by accident

## Usage

```
python ioc_extractor.py samples/report.txt
```

Output:

```
cve     CVE-2021-44228
domain  cdn[.]malware-test[.]example
email   billing[@]lure[.]example
ipv4    203[.]0[.]113[.]77
md5     d41d8cd98f00b204e9800998ecf8427e
url     hxxps://cdn[.]malware-test[.]example/stage2/payload[.]php
```

Exit code: 0 on success.

## Limitations

No IPv6. Domains are matched by shape, so review results before blocking anything.

## Tests

```
python -m unittest
```

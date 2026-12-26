# Web Attack Log Analyzer

Finds attack attempts in Apache and Nginx access logs.

## Features

- Detects SQL injection, XSS, path traversal, command injection and Log4Shell
- Undoes repeated URL encoding used to evade filters
- Highlights attacks that got a 2xx response

## Usage

```
python web_log_analyzer.py samples/access.log
```

Output:

```
line 2: 203.0.113.9 sql-injection [200] "GET /products?id=5' OR 1=1 HTTP/1.1"  <- server answered 2xx, investigate
line 2: 203.0.113.9 scanner-user-agent [200] "GET /products?id=5' OR 1=1 HTTP/1.1"  <- server answered 2xx, investigate
line 3: 198.51.100.4 path-traversal [403] 'GET /view?f=../../etc/passwd HTTP/1.1'
line 4: 198.51.100.4 sensitive-file [404] 'GET /.env HTTP/1.1'
203.0.113.9: sql-injection x1, scanner-user-agent x1
198.51.100.4: path-traversal x1, sensitive-file x1
2 suspicious IP(s), 0 unparsed line(s)
```

Exit codes: 0 means clean, 1 means findings, 2 means an error.

## Limitations

Signature-based, and access logs contain no POST bodies, so some attacks will be missed.

## Tests

```
python -m unittest
```

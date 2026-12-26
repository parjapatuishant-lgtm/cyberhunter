# Security Grading & Reports

## HTTP Header Scoring (`A+` to `F`)
| Header | Weight | Purpose |
| :--- | :--- | :--- |
| `Content-Security-Policy` | 25 | Mitigates XSS & data injection |
| `Strict-Transport-Security` | 20 | Enforces HTTPS |
| `X-Frame-Options` | 15 | Prevents clickjacking |
| `X-Content-Type-Options` | 15 | Prevents MIME-type sniffing |
| `Referrer-Policy` | 15 | Controls referrer leakage |
| `Permissions-Policy` | 10 | Restricts browser APIs |

- Using `unsafe-inline` or `unsafe-eval` in CSP deducts **8 points** and triggers a warning.
- Exposing `Server`, `X-Powered-By`, or `X-AspNet-Version` triggers an information disclosure warning.

## Exporting Reports
Add `--json <file>` or `--html <file>` to any subcommand:
```bash
cyberhunter scan example.com --json out.json --html out.html
```

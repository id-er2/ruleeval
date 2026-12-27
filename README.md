# ruleeval

Apply detection rules to log files and print alerts.

Write a small JSON rule that says what a suspicious log entry looks
like, point ruleeval at a log, and it tells you which rules fired. The
idea comes from Sigma rules in a SOC; the format here is much simpler
and runs with nothing but Python.

## Use

> **Windows:** type `python` where these examples say `python3`. The Python
> installer puts `python` and `py` on PATH, not `python3`.

```console
$ python3 ruleeval.py --rules examples/ --log /var/log/auth.log
[HIGH] Possible SSH brute force (ssh-bruteforce) - 41 matching entries
  203.0.113.7: 41
  Many failed SSH logins from one address.
1 rule fired
```

Alerts print highest severity first. Exit code is `1` when any rule
fired, `0` when nothing matched, `2` on bad rules or unreadable files,
so it drops straight into scripts and cron.

## Log format

Each line is tried as a JSON object first, so structured logs match on
their own fields:

```json
{"method": "GET", "path": "/admin/config", "status": 200}
```

Anything that is not JSON becomes `{"message": "the raw line"}`, and
plain-text conditions read the `message` field. Blank lines are ignored.
Multiple `--log` files are scanned together.

## Rule format

```json
{
  "id": "ssh-bruteforce",
  "title": "Possible SSH brute force",
  "severity": "high",
  "description": "Many failed SSH logins from one address.",
  "match": [{"op": "contains", "value": "Failed password"}],
  "threshold": {"count": 5, "extract": "from (\\S+)"}
}
```

- `id`, `title` are required. `severity` is `low`, `medium`, `high` or
  `critical` (default `medium`); `description` is optional and printed
  with the alert.
- `match` is a list of conditions. Every condition must hold for an
  entry to count. Each condition has an `op`, an optional `field`
  (default `message`), and usually a `value`:
  - `contains` - value appears in the field
  - `equals` - field equals the value exactly
  - `regex` - value is a regular expression searched in the field
  - `exists` - the field is present at all (no `value` needed)
- `threshold` is optional. Without it, any match raises one alert with
  the total count. With it, matches are grouped and only groups reaching
  `count` alert:
  - `group_by` names a JSON field to group on (structured logs)
  - `extract` is a regex whose first capture group becomes the group
    key (plain-text logs); `extract` wins when both are present

`--rules` accepts rule files and directories; a directory contributes
every `.json` file inside it. `--min-severity high` hides the noise,
`--json` prints the alerts as JSON for another tool to consume.

Two starter rules live in [examples/](examples).

## Requirements

Python 3.8+. No dependencies.

## Tests

```console
$ python3 -m unittest discover -s tests
```

## License

MIT, see [LICENSE](LICENSE).

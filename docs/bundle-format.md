# Incident bundle format

An incident bundle is a gzip-compressed tar archive (`.tar.gz`) that can be
analyzed offline, without root and without access to the original server:

```bash
whydidit bundle create --source /var/log/myapp --output incident.tar.gz
whydidit analyze incident.tar.gz
```

## Layout

```text
manifest.json
logs/nginx-error.log
logs/nginx-access.log
logs/journal.log
logs/app.log
```

`manifest.json`:

```json
{
  "format": "whydidit-bundle",
  "version": 1,
  "createdAt": "2026-12-28T14:02:11.000Z",
  "sources": [
    { "name": "nginx-error.log", "kind": "nginx-error", "path": "logs/nginx-error.log" }
  ]
}
```

- `format` must be `whydidit-bundle`, `version` must be `1`.
- Log files under `logs/` are parsed by filename hint and content
  (Nginx error/access, journal JSON or syslog, structured app JSON, generic).
- A bundle without a manifest is still analyzed; sources are inferred and
  the report says so. Sources listed in the manifest but missing from the
  archive are reported as unavailable.
- Original timestamps inside log lines are preserved.

## Creation

`bundle create` reads log files from `--source`, redacts secrets line by
line **before** packaging, writes the manifest, and refuses to overwrite an
existing output without `--force`.

## Analysis safety

Bundles are untrusted input. Analysis:

- parses the archive **in memory only** — nothing is extracted to disk,
  nothing is executed, unsupported file types are skipped and reported;
- rejects absolute paths, `..` path traversal, symlinks/hardlinks, device
  and other non-regular entries;
- enforces size limits: compressed bundle (`maxBundleBytes`, default
  50 MiB), per-entry and total decompressed size, and entry count;
- supports ustar, GNU long names, and pax `path=` headers;
- never uploads anything anywhere.

## Hand-building a bundle

Any `.tar.gz` (or plain `.tar`) with the layout above works, e.g.:

```bash
mkdir -p bundle/logs
cp /var/log/nginx/error.log bundle/logs/nginx-error.log
journalctl -u myapp --since "1 hour ago" -o json > bundle/logs/journal.log
# write manifest.json as above, then:
tar -czf incident.tar.gz -C bundle manifest.json logs
```

Remember to review logs for secrets before sharing a hand-built bundle;
`bundle create` redacts automatically, manual `tar` does not.

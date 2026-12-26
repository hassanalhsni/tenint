# External audit collection

Tenint emits one validated JSON line to stdout for each MCP decision and, when configured, appends the same line to `tenint-YYYY-MM-DD.ndjson`. Keep retention, access control, and remote collection outside the gateway. Deduplicate by `eventId` if both stdout and file inputs are collected.

For Filebeat, copy `filebeat.yml` and point its path at the gateway audit directory. The example uses `/var/log/tenint` and console output. Before switching to an Elastic destination, collect more than 1 KiB of events including a denial, and verify parsed `tenint.decision` and matching `eventId` values against the source file.

From the repository root on Linux, run the synthetic collection exercise with Docker and Python 3:

```bash
python3 testing_folder/filebeat_exercise.py generate /tmp/tenint-filebeat-exercise
timeout 25s docker run --rm --user root \
  -v /tmp/tenint-filebeat-exercise:/var/log/tenint:ro \
  -v "$PWD/examples/monitoring/filebeat.yml:/usr/share/filebeat/filebeat.yml:ro" \
  docker.elastic.co/beats/filebeat:8.19.27 \
  -e -c /usr/share/filebeat/filebeat.yml --strict.perms=false \
  > /tmp/tenint-filebeat-console.json 2> /tmp/tenint-filebeat-stderr.log || test "$?" -eq 124
python3 testing_folder/filebeat_exercise.py verify \
  /tmp/tenint-filebeat-exercise /tmp/tenint-filebeat-console.json
```

The verifier requires the source to exceed 1 KiB, a parsed denial, and a one-to-one match of all source and collected event IDs. The fixture contains only synthetic audit fields.

For Splunk Universal Forwarder, monitor the same `tenint-*.ndjson` path as line-delimited JSON, assign a dedicated source type, and use the event ID for deduplication in downstream searches.

For Azure Monitor Agent, create a JSON file collection rule for the same path and map `v`, `time`, `eventId`, `decision`, `reason`, `tool`, `rows`, and `latencyMs` into a custom table in a Sentinel workspace. Keep tenant and actor values pseudonymous. Do not collect the gateway's stderr diagnostics as ticket content.

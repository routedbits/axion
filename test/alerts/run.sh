#!/bin/sh
# Tests the alert rules, and the syntax of all PromQL in the dashboards: promtool reads
# each query as a rule. Queries of logs begin with {job=, and are no PromQL.
set -eu
cd /src
(
	echo 'groups: [{name: dashboards, rules: ['
	grep -hE '^ *"expr": "' examples/grafana/*.json | grep -v '"{job=' |
		sed -E 's/\$__(rate_|)interval|\$__range/5m/g; s/^ *"expr": (".*"),?$/{record: query, expr: \1},/'
	echo ']}]'
) >/tmp/queries.yml
promtool check rules --lint=none /tmp/queries.yml
promtool test rules test/alerts/alerts.yml

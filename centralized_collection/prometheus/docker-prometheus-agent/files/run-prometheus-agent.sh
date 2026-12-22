#!/usr/bin/env bash

exec prometheus --agent --config.file=/etc/agent/agent.yaml --storage.agent.path=/etc/agent/data \
  --web.listen-address=127.0.0.1:20853

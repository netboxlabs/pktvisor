# docker
Here we provide an example of how to collect `pktvisord` metrics with `telegraf`

This directory contains:
- [docker compose](./docker-compose.yml)
- [telegraf config](./config/telegraf.conf)
- [docker image with pktvisord and telegraf](./with_telegraf)
- [setup script](./setup.sh)

## docker-compose
The docker-compose file has elastisearch, kibana, grafana, and 2 demo pktvisor containers forwarding to elasticsearch via an in-built telegraf

Elasticsearch runs with its security turned off, so Kibana, on port 5601, shows all indexed data without a login. Run this example on localhost or a trusted network only.

## how to:
```
# assuming you're in this folder:
docker-compose build pktvisor-pop1
docker-compose pull
docker-compose up -d
./setup.sh

# then go to localhost:3000 and login with admin:admin
```

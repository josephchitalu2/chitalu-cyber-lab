# SOC Telemetry & ELK Stack Setup

`soc_elk/` exports platform findings in Elastic Common Schema (ECS) format and ships them to a Dockerized Elasticsearch, Logstash, and Kibana pipeline.

## Pipeline Components

- `soc_elk/ecs_shipper.py` — converts scan, threat-intel, and CSPM findings into `data/ecs_telemetry.ndjson`
- `soc_elk/docker-compose.yml` — local Elasticsearch, Logstash, and Kibana stack
- `soc_elk/logstash.conf` — Logstash ingestion and index routing pipeline
- `soc_elk/kibana_detections.ndjson` — saved Kibana detection rules and dashboards

## Running Locally

    python3 main.py ship-elk
    docker compose -f soc_elk/docker-compose.yml up -d

To tear down the stack when finished:

    docker compose -f soc_elk/docker-compose.yml down

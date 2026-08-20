#!/usr/bin/env python3

import os
import subprocess

from diagrams import Cluster, Diagram, Edge
from diagrams.custom import Custom
from diagrams.onprem.client import Client
from diagrams.onprem.database import PostgreSQL
from diagrams.onprem.monitoring import Grafana, Prometheus

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.normpath(os.path.join(HERE, "..", "img", "architecture"))
os.makedirs(os.path.dirname(OUT), exist_ok=True)

OTEL_ICON = os.path.join(HERE, "assets", "opentelemetry.png")

STACK_ICON = os.path.join(HERE, "assets", "stack.png")
os.makedirs(os.path.dirname(STACK_ICON), exist_ok=True)
_STACK_GV = """digraph {
  bgcolor="transparent"
  graph [dpi=150]
  node [shape=box, style="filled,rounded", fillcolor="#8ecae6", color="#2f5d7c",
        penwidth=2, fixedsize=true, width=1.5, height=0.95, label=""]
  b3 [pos="34,-30!"]
  b2 [pos="17,-15!"]
  b1 [pos="0,0!"]
}"""
subprocess.run(
    ["neato", "-n2", "-Tpng", "-o", STACK_ICON],
    input=_STACK_GV, text=True, check=True,
)

graph_attr = {
    "fontsize": "22",
    "bgcolor": "white",
    "pad": "0.6",
    "splines": "spline",
    "nodesep": "1.0",
    "ranksep": "1.5",
}

with Diagram(
    "",
    filename=OUT,
    outformat="png",
    show=False,
    direction="LR",
    graph_attr=graph_attr,
) as diag:
    fleet = Custom("Your services\n(vulnprofiler embedded)", STACK_ICON)
    reader = Custom("OpenTelemetry Collector", OTEL_ICON)
    collector = Custom("vulnemetry-collector", STACK_ICON)

    vulndb = PostgreSQL("Vulnerability database")
    upstream = Client("vuln.go.dev + GHSA")

    prom = Prometheus("Prometheus")
    graf = Grafana("Grafana")

    fleet >> Edge(label="execution counters") >> reader
    reader >> Edge(label="OTLP") >> collector

    collector << Edge(xlabel="advisories", style="dashed",
                      color="firebrick", constraint="false") << vulndb
    vulndb << Edge(style="dashed",
                   color="firebrick", constraint="false") << upstream

    collector >> Edge(label="vulnexec_hits + samples") >> prom
    prom >> Edge(label="PromQL") >> graf

    diag.dot.edge(reader.nodeid, vulndb.nodeid, style="invis", weight="0")
    diag.dot.edge(fleet.nodeid, upstream.nodeid, style="invis", weight="0")

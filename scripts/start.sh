#!/bin/bash

sudo lsof -t -i :6653 | xargs -r sudo kill -9
sudo mn -c
echo "Environment cleaned"
sleep 5

PYTHONPATH=src ryu-manager config/ryu.conf src/ddos_detector.py > ryu.log 2>&1 &
RYU_PID=$!

sleep 3

sudo python3 simulation/topo_ddos.py
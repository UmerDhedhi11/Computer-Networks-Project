#!/bin/bash
# Print the interface name that owns IPv4 address $1 (interface order inside containers is not fixed).
ip -o -4 addr show | awk -v ip="$1" 'index($4, ip"/")==1 {print $2; exit}'

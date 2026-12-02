#!/usr/bin/env bash
# Run every experiment: RTT in $RTTS (default 0 50 100 ms = 3 network conditions) x $RUNS runs (default 3).
# Env overrides:  RTTS="0 100" RUNS=5 N_LOAD=500 scripts/run_all.sh
set -euo pipefail
cd "$(dirname "$0")/.."
RTTS=${RTTS:-"0 50 100"}; RUNS=${RUNS:-3}; N_LOAD=${N_LOAD:-1000}
EX="python3 /opt/lab/client/experiments.py"
mkdir -p results/raw
for rtt in $RTTS; do
  echo "================ RTT ${rtt} ms ================"
  scripts/set_rtt.sh "$rtt"
  for run in $(seq 1 "$RUNS"); do
    echo "--- run $run"
    docker exec client-alpha $EX latency     --rtt "$rtt" --run "$run" --count 20
    docker exec client-alpha $EX smtp-timing --rtt "$rtt" --run "$run" --count 10
    docker exec client-alpha $EX tls         --rtt "$rtt" --run "$run" --count 10
    docker exec client-alpha $EX load        --rtt "$rtt" --run "$run" --count "$N_LOAD"
    sleep 5                                   # let the Postfix queue drain
  done
done
echo "================ SPF / DKIM (RTT 0) ================"
scripts/set_rtt.sh 0 >/dev/null
for run in $(seq 1 "$RUNS"); do
  docker exec client-alpha $EX clear
  docker exec client-alpha $EX auth --scenario legit    --run "$run" --count 10
  docker exec spoofer      $EX auth --scenario spoof    --run "$run" --count 10
  docker exec spoofer      $EX auth --scenario tampered --run "$run" --count 10
done
python3 client/analyze.py results/raw results

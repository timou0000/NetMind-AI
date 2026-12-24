#!/bin/bash
# Lance les executions S5 (calibration puis attaques), en sautant celles deja faites.
cd "$(dirname "$0")/.."
./lab/start_ovs.sh
for k in 1 2; do
  [ -f data/lab/S5V_calib_rate0_run${k}_flows.csv ] && continue
  python3 lab/s5v_collect.py calib 0 $k
  mn -c >/dev/null 2>&1
done
for rate in 100 30 15 10 5; do
  for k in 1 2 3; do
    [ -f data/lab/S5V_attack_rate${rate}_run${k}_flows.csv ] && continue
    python3 lab/s5v_collect.py attack $rate $k
    mn -c >/dev/null 2>&1
  done
done
echo "TERMINE"
ls data/lab/S5V_*_flows.csv | wc -l

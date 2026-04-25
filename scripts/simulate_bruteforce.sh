#!/bin/bash
# SSH Brute Force Simulation Script
# Run ONLY on your own lab VM

echo "[*] Starting SSH brute force simulation..."
for i in {1..10}; do
  echo "[*] Attempt $i..."
  ssh -o StrictHostKeyChecking=no -o ConnectTimeout=5 wronguser@localhost 2>/dev/null
done
echo "[+] Done. Check Kibana: log_message: *wronguser*"

#!/bin/bash
# Detached kismet build launcher. Spawns the build under setsid so SSH can
# return immediately. Writes log + PID to ~/sources/kismet/build.log / build.pid.
cd ~/sources/kismet
rm -f build.log build.pid

# Use setsid + nohup + closed stdin/stdout/stderr to fully detach from the
# SSH-spawned shell, so the parent SSH session doesn't wait on its descendants.
setsid nohup bash -c '
  cd ~/sources/kismet
  echo "[$(date)] Re-running config.status" >> build.log
  ./config.status --recheck >> build.log 2>&1
  ./config.status >> build.log 2>&1
  echo "[$(date)] Starting make -j2 kismet" >> build.log
  make -j2 kismet >> build.log 2>&1
  rc=$?  # read before $(date) below resets it
  echo "[$(date)] DONE exit=$rc" >> build.log
' </dev/null >/dev/null 2>&1 &
echo $! > build.pid
disown
echo "Launched build pid=$(cat build.pid)"

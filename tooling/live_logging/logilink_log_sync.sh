#!/bin/sh

TFTP_SERVER="192.168.2.1"    # IP of your Raspberry Pi
REMOTE_DIR="logilink_logs"   # Folder on Pi's TFTP server
LOG_SOURCE="/tmp/messages"

while true
do
    # Check if log file is non-empty
    if [ -s "$LOG_SOURCE" ]; then
       TIMESTAMP=$(date +%Y%m%d_%H%M%S)
       REMOTE_FILE="${REMOTE_DIR}/camera_${TIMESTAMP}.log"

       echo "Uploading log to ${TFTP_SERVER} as ${REMOTE_FILE}"

       # Send the file via TFTP
       tftp -p -r "${REMOTE_FILE}" -l "${LOG_SOURCE}" "${TFTP_SERVER}"

       # Check if transfer was successful
       if [ $? -eq 0 ]; then
           echo "Upload successful, clearing local log"
           > "${LOG_SOURCE}"  # Safely empty the log file
       else
           echo "Upload failed, keeping log for next attempt"
       fi
    else
       echo "No new log entries, skipping upload"
    fi

    # Sleep 5 minutes before next check
    sleep 300
done
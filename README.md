# Secure IoT Infection

Tools and methods from the [KISSHome Project](https://kisshome.de/) for safely reproducing IoT malware infections in order to generate high‑quality, real‑world network captures for anomaly‑detection research.
This repository highlights selected work from the KISSHome project, curated to present my approach for prospective collaborators and recruiters.
It excludes confidential data and proprietary project results.

## Objective of my work

- Build a repeatable lab environment that allows controlled infection of physical IoT devices.
- Produce ground‑truth traffic captures that can be compared against samples collected in emulation (e.g., QEMU).
- Validate that traffic generated in emulated runs matches what genuine devices produce when infected with the same malware.

## The secure network

Two-box, dual-subnet lab to keep malware traffic boxed in and observable. Entry router is a FRITZ!Box 7590 on the campus LAN; static routes push anything bound for the infected gear toward a second FRITZ!Box 7690 that only serves as WLAN access point. Between them sits a Raspberry Pi 5 with two NICs:

- 192.168.188.0/24 — clean side with internet and VPN reachability
- 192.168.2.0/24 — dirty side where the infected IoT devices live

![Lab network layout](networkplan.png)

The Pi acts as firewall and tap: iptables rate-limits floods (about 30 packets per second), blocks outbound SSH/Telnet/HTTP/HTTPS and ELF uploads, logs drops to syslog, assigns static DHCP leases, and runs the traffic logger. The AP’s capture function plus the KISSHome traffic logger record per-MAC pcaps; the Pi syncs them for analysis.

Control path stays out-of-band: I manage the lab through an SSH tunnel from a VPN into the Pi, so I can kill routes or ports fast if a sample misbehaves. Worst case, yanking the FRITZ!Box 7590 uplink or the static route cuts the sandbox off immediately.

## Finding and preparing exploitable IoT devices

The goal was simple: get a real, physical box infected and talking so we could watch the traffic. Finding models with public exploits was easy; actually tracking down the old hardware was the hard part. I kept a shopping list of vulnerable devices and set two scrapers to ping [eBay](/tooling/device_crawling/scraper_ebay.py) and [Kleinanzeigen](/tooling/device_crawling/scraper_kleinanzeigen.py) once a day for any hits.

That crawl delivered four devices (three IP cameras and one smart switch) with known exploits. Two of the cameras gave up root over telnet:

- [Aqara G2H Pro IP Camera](https://github.com/Wh1terat/aQRootG3)
- [LogiLink WC0030A IP Camera](https://jelmertiete.com/2016/03/14/IoT-IP-camera-teardown-and-getting-root-password/)

Most malware closes SSH/Telnet (22/23) after infection to keep the box for itself, so I dropped a tiny telnet backdoor into each boot sequence:

- Aqara (overwriting the post_init.sh script we found):

```
#!/bin/sh
fw_manager.sh -r  # Start firmware as normal
passwd -d $USER   # Clear $USER password
fw_manager.sh -t -k  # Enable tty and start telnetd
busybox telnetd -l /bin/sh -p 12345
```

- LogiLink (inserting into boot.sh):

```
busybox telnetd -l /bin/sh -p 54321 &
```

Crashes happen (busybox on tiny chips plus large DDoS traffic), so I implemented logging: dmesg synced back to the central Raspberry Pi for the [Aqara](/tooling/live_logging/dmesg_sync_aqara.sh), and a TFTP log dump for the [LogiLink](/tooling/live_logging/logilink_log_sync.sh).

## Infecting the devices

Once we spotted a live C2 while emulating in QEMU, I pulled the matching sample from MalwareBazaar and dropped it onto the camera over FTP or telnet. I kept only one device on the lab network at a time to avoid cross‑infection. Most runs used Mirai, Bashlite, or Gafgyt—different families but the C2 handshakes look alike.

After launch, I tailed the traffic and post‑processed the pcaps with our Python detectors for C2 [registration](/tooling/infection_detection/detect_mirai_registration.py) and [heartbeat](/tooling/infection_detection/detect_mirai_heartbeat.py). If the C2 stayed responsive, I let the sample run until the server went quiet (anywhere from a few hours to a week).

## Comparing the results

Traffic from QEMU runs was clean: camera ↔ C2 only—no cloud backend, no mobile app noise. The real devices, however, were chatty. I filtered those pcaps down to C2 flows and DDoS targets so both datasets had comparable scope. Final comparison was feature‑based; see the extractor in [tooling/feature_extraction/main.rs](/tooling/feature_extraction/main.rs).

# Packet Lens

A command-line packet sniffer that reads pcap captures or listens on a raw socket, decodes Ethernet, IPv4, TCP and UDP headers byte by byte, and logs every packet with a summary of the traffic.

**Built for:** Workora Cyber Security, Task 7 (Network Packet Sniffer)

![The tool running in a terminal](screenshot.png)

## What it does

- Reads pcap capture files from tcpdump or Wireshark, and listens live on Windows and Linux through a raw socket, with administrator rights
- Decodes the Ethernet header with VLAN tags, every IPv4 field with options and fragments, and TCP and UDP ports, flags and payloads
- Checks each IPv4 header with the RFC 1071 checksum, and marks fragments and packets the capture cut short
- Says what each packet carries: DNS names and answers, TLS server names, HTTP request lines, NTP times
- Shows payload bytes in hex and as text, and filters by protocol, port or address
- Sums up a capture: protocols, top ports and senders, TCP flags, odd packets and port scans, all saved to a log file

## Run it

1. Install Python 3.10 or newer.
2. Nothing to install: Python 3.10 or newer is enough.
3. Read the practice capture: `python sniff.py data/office.pcap`, or only its summary: `python sniff.py data/office.pcap --summary`.
4. Look inside the web traffic: `python sniff.py data/office.pcap --port 80 --payload 64`.
5. Make the sample log: `python sniff.py data/office.pcap --payload 32 --log office-log.txt`.
6. Listen live for 20 seconds, as administrator on Windows or with sudo on Linux: `python sniff.py --live --seconds 20 --log live-log.txt`.
7. Run the checks: `python check.py`.

## How I checked it

- `python check.py` runs the checks that came with the task.
- WRITE ONE OR TWO LINES ON WHAT ELSE YOU TESTED BY HAND.

## Captures and privacy

office-log.txt is the log of the practice capture, which is made up: its internet addresses come from the ranges kept for documentation. I listen live only on my own computer and network. Live captures and their logs can hold private data, so the .gitignore keeps them out of this repository.

## What this project taught me

WRITE TWO OR THREE SENTENCES IN YOUR OWN WORDS: WHAT WAS NEW, WHAT WAS HARD, WHAT YOU WOULD DO NEXT.

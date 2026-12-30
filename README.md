# Port Check

A command-line tool that checks which TCP ports on a computer answer, tells open, closed and filtered apart, reads what each service says first, and saves a log of every scan.

**Built for:** Workora Cyber Security, Task 2 (Port Status Checker)

![The tool running in a terminal](screenshot.png)

## What it does

- Reads ports and ranges such as 22,80,8000-8010, and names any mistake in them
- Says whether the target is this computer, the local network or the internet, and asks for permission before it scans the internet
- Tries up to 500 ports at the same time, with a timeout for each
- Tells open, closed and filtered apart, and reports other network errors with their reason
- Reads what each open port says first (its banner) and makes it safe to print
- Saves a log with the time, the target, the settings, the totals and every port that answered

## Run it

1. Install Python 3.10 or newer.
2. Start the practice services: `python practice_server.py`, and leave that terminal open.
3. In a second terminal, scan them: `python portcheck.py 127.0.0.1 --ports 6100-6110 --banner --log scan-log.txt`.
4. Run the checks: `python check.py`.

## How I checked it

- `python check.py` passes all 16 checks.
- With `--timeout 1`, the six closed ports showed as filtered, because Windows takes about 2 seconds to report a closed port.
- Scanning 203.0.113.5 without permission was refused.
- The log of my practice scan is in [scan-log.txt](scan-log.txt).

![All 16 checks passing](screenshot-checks.png)

## Use it responsibly

I scan only my own computer, or a machine I have written permission to test. The tool asks for --i-have-permission before it scans an address on the internet, and the practice services listen on 127.0.0.1 only.

## What this project taught me

While working on this project, I learned how open, closed, and filtered ports work and how they help us understand network security. I also understood that setting a timeout too short can sometimes lead to incorrect results. One of the new things I tried was running a server and a port scanner in two separate terminals. It was a good learning experience, and in the future, I would like to improve the tool by adding an option to scan only the most commonly used ports.
